"""Lista e detalhe de computadores, e adicionar/importar."""
from datetime import timedelta

from django.contrib import messages
from django.db.models import Count, Q
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone

from portal.audit import audit
from portal.csvutil import csv_response
from portal.models import AuditEvent
from portal.pagination import paginate
from portal.permissions import perm_required

from .. import importer
from ..forms import ServerForm
from ..models import InstalledProgram, ProgramChange, Server, KINDS, STATUSES, STALE_DAYS, kind_filter, status_filters
from ._common import MODULE, VIEW, RECENT_DAYS


def rejected_reports(now, limit=10):
    """Relatórios recusados (nome desconhecido ou IP diferente do esperado) nos últimos dias: um por computador, o mais recente."""
    events = AuditEvent.objects.filter(action="server_report_rejected", created_at__gte=now - timedelta(days=STALE_DAYS))
    seen = {}
    for e in events.order_by("-created_at")[:500]:
        seen.setdefault(e.target, e)
    return list(seen.values())[:limit], len(seen)


@perm_required(VIEW)
def server_list(request):
    now = timezone.now()
    recent = now - timedelta(days=RECENT_DAYS)
    filters = status_filters(now)
    base = Server.objects.filter(is_active=True)
    counts = base.aggregate(total=Count("pk"), **{k: Count("pk", filter=q) for k, q in filters.items()})
    qs = base.annotate(
        n_programs=Count("programs", filter=Q(programs__removed_at__isnull=True), distinct=True),
        n_changes=Count("changes", filter=Q(changes__at__gte=recent), distinct=True),
    ).order_by("name")
    q = request.GET.get("q", "").strip()
    status = request.GET.get("status", "")
    iis = request.GET.get("iis", "")
    os_name = request.GET.get("os", "")
    kind = request.GET.get("kind", "")
    if q:
        qs = qs.filter(Q(name__icontains=q) | Q(ip_address__startswith=q))
    if kind in dict(KINDS):
        qs = qs.filter(kind_filter(kind))
    if status in filters:
        qs = qs.filter(filters[status])
    if iis in ("yes", "no"):
        qs = qs.filter(has_iis=iis == "yes")
    if os_name:
        qs = qs.filter(os=os_name)
    page, keep = paginate(request, qs)
    systems = sorted(set(base.exclude(os="").values_list("os", flat=True)))
    problem = {"ok": "text-emerald-600", "never": ""}
    cards = [("", "Total", counts["total"], "")] + [
        (code, label, counts[code], problem.get(code, "text-red-600" if counts[code] else ""))
        for code, label, _ in STATUSES]
    rejected, n_rejected = rejected_reports(now) if request.user.has_perm("servidores.manage_servers") else ([], 0)
    return render(request, "servidores/list.html", {
        "rejected": rejected, "n_rejected": n_rejected, "servers": page, "page": page, "keep": keep, "total": counts["total"], "cards": cards, "statuses": STATUSES,
        "systems": systems, "kinds": KINDS,
        "filters": {"q": q, "status": status, "iis": iis, "os": os_name, "kind": kind}, "stale_days": STALE_DAYS})


def _programs(server, request):
    qs = server.programs.all()
    q = request.GET.get("q", "").strip()
    scope = request.GET.get("scope", "")
    removed = request.GET.get("removed") == "1"
    if not removed:
        qs = qs.filter(removed_at__isnull=True)
    if q:
        qs = qs.filter(Q(name__icontains=q) | Q(publisher__icontains=q) | Q(version__istartswith=q))
    if scope in InstalledProgram.Scope.values:
        qs = qs.filter(scope=scope)
    return qs.order_by("name"), {"q": q, "scope": scope, "removed": removed}


@perm_required(VIEW)
def server_detail(request, pk):
    server = get_object_or_404(Server, pk=pk, is_active=True)
    tab = request.GET.get("tab", "programs")
    tab = tab if tab in ("programs", "changes", "info") else "programs"
    recent = timezone.now() - timedelta(days=RECENT_DAYS)
    ctx = {"server": server, "tab": tab, "recent_days": RECENT_DAYS,
           "n_programs": server.programs.filter(removed_at__isnull=True).count(),
           "n_changes": server.changes.filter(at__gte=recent).count()}
    if tab == "programs":
        qs, f = _programs(server, request)
        changes = server.changes.filter(at__gte=recent)
        new = set(changes.filter(kind=ProgramChange.Kind.INSTALLED).values_list("name", flat=True))
        updated = set(changes.filter(kind=ProgramChange.Kind.UPDATED).values_list("name", flat=True))
        page, keep = paginate(request, qs, per_page=50)
        for p in page:
            p.tag = "new" if p.name in new else "updated" if p.name in updated else ""
        ctx.update(page=page, keep=keep, filters=f)
    elif tab == "changes":
        page, keep = paginate(request, server.changes.all(), per_page=50)
        ctx.update(page=page, keep=keep)
    return render(request, "servidores/detail.html", ctx)


@perm_required(VIEW)
def server_programs_export(request, pk):
    server = get_object_or_404(Server, pk=pk, is_active=True)
    programs, _ = _programs(server, request)
    rows = (
        (server.name, p.name, p.version, p.publisher, p.install_date, p.get_scope_display(),
         timezone.localtime(p.first_seen).strftime("%Y-%m-%d"),
         timezone.localtime(p.removed_at).strftime("%Y-%m-%d") if p.removed_at else "")
        for p in programs)
    header = ["Servidor", "Programa", "Versão", "Fabricante", "Data de instalação", "Âmbito", "Visto pela 1.ª vez", "Removido em"]
    return csv_response(f"programas-{server.name}.csv", header, rows)


@perm_required("servidores.manage_servers")
def server_import(request):
    result = None
    if request.method == "POST":
        f = request.FILES.get("file")
        if not f:
            messages.error(request, "Escolha um ficheiro CSV.")
        else:
            try:
                result = importer.import_csv(importer.decode(f.read(importer.MAX_BYTES + 1)))
            except importer.ImportError_ as exc:
                messages.error(request, str(exc))
            else:
                audit(request, "servers_imported", f.name[:200],
                      f"{result['created']} criados, {result['updated']} atualizados, {len(result['skipped'])} ignorados",
                      module=MODULE)
    return render(request, "servidores/import.html", {"result": result})


@perm_required("servidores.manage_servers")
def server_add(request):
    form = ServerForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        server = form.save()
        audit(request, "server_added", server.name, f"IP {server.ip_address or '—'}", module=MODULE)
        messages.success(request, f"Servidor {server.name} adicionado.")
        return redirect("servidores:list")
    return render(request, "servidores/add.html", {"form": form})
