import csv
from datetime import timedelta

from django.contrib import messages
from django.db.models import Count, Min, Q
from django.db.models.functions import Lower
from django.http import HttpResponse, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST
from django.utils import timezone

from portal import modules, ratelimit
from portal.audit import audit, record_event
from portal.clientip import client_ip
from portal.pagination import paginate
from portal.permissions import perm_required

from . import importer, reports, versions, vulnmail
from .forms import DomainsForm, RecipientForm, ServerForm, VulnerabilityForm
from .models import InstalledProgram, VulnEmailLog, VulnRecipient, VulnSettings, Vulnerability, ProgramChange, ReportToken, Server, KINDS, STATUSES, STALE_DAYS, kind_filter, status_filters

MODULE = "servidores"


def _too_many(message, wait):
    resp = JsonResponse({"error": message}, status=429)
    resp["Retry-After"] = str(wait)
    return resp


def _token(request):
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        return None
    token = ReportToken.objects.filter(token_hash=ReportToken.hash_token(header[7:].strip())).first()
    if not token or not token.valid:
        return None
    return token


@csrf_exempt
@require_POST
def report_api(request):
    """POST JSON com Authorization: Bearer <token>. Só aceita servidores da lista, vindos do IP esperado."""
    ip = client_ip(request)
    if ratelimit.ip_blocked(ip):
        return _too_many("Demasiadas tentativas com token inválido. Tente novamente dentro de alguns minutos.", 900)
    module = modules.get(MODULE)
    token = _token(request)
    if token is None or not modules.is_enabled(module):
        record_event(None, "server_report_auth_failed", "API", "token inválido, expirado ou módulo desligado", ip,
                     module=MODULE)
        if ratelimit.register_auth_failure(ip):
            record_event(None, "api_ip_blocked", ip or "", f"{ratelimit.FAIL_MAX} tokens inválidos em 15 minutos", ip,
                         module=MODULE)
        return JsonResponse({"error": "Token inválido, expirado ou sem permissão."}, status=401)
    allowed, wait = ratelimit.allow_request(f"report-{ip}")
    if not allowed:
        return _too_many("Demasiados relatórios deste endereço.", wait)
    try:
        report = reports.parse(request.body)
    except reports.InvalidReport as exc:
        return JsonResponse({"error": str(exc)}, status=400)
    server = Server.objects.filter(name=report["hostname"], is_active=True).first()
    if server is None or (server.ip_address and server.ip_address != ip):
        reason = "servidor desconhecido" if server is None else f"IP {ip} diferente do esperado ({server.ip_address})"
        record_event(None, "server_report_rejected", report["hostname"], reason, ip, module=MODULE)
        return JsonResponse({"error": "Servidor não autorizado."}, status=403)
    counts = reports.apply(server, report, ip)
    token.last_used = timezone.now()
    token.save(update_fields=["last_used"])
    return JsonResponse({"ok": True, "changes": counts})


VIEW = "servidores.view_server"
RECENT_DAYS = 30


def _csv_safe(value):
    value = "" if value is None else str(value)
    return "'" + value if value[:1] in ("=", "+", "-", "@", "\t", "\r") else value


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
    cards = [("", "Total", counts["total"], "text-slate-900")] + [
        (code, label, counts[code], {"ok": "text-emerald-600", "never": "text-slate-900"}.get(code, "text-red-600" if counts[code] else "text-slate-900"))
        for code, label, _ in STATUSES]
    return render(request, "servidores/list.html", {
        "servers": page, "page": page, "keep": keep, "total": counts["total"], "cards": cards, "statuses": STATUSES,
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
    qs, _ = _programs(server, request)
    resp = HttpResponse(content_type="text/csv; charset=utf-8")
    resp["Content-Disposition"] = f'attachment; filename="programas-{server.name}.csv"'
    resp.write("\ufeff")  # Excel reconhece UTF-8
    w = csv.writer(resp, delimiter=";")
    w.writerow(["Servidor", "Programa", "Versão", "Fabricante", "Data de instalação", "Âmbito", "Visto pela 1.ª vez", "Removido em"])
    for p in qs:
        w.writerow([_csv_safe(x) for x in (
            server.name, p.name, p.version, p.publisher, p.install_date, p.get_scope_display(),
            timezone.localtime(p.first_seen).strftime("%Y-%m-%d"),
            timezone.localtime(p.removed_at).strftime("%Y-%m-%d") if p.removed_at else "")])
    return resp


def _active_programs():
    """Programas instalados agora, em servidores ativos."""
    return InstalledProgram.objects.filter(removed_at__isnull=True, server__is_active=True)


@perm_required(VIEW)
def program_search(request):
    """Um programa por linha (nome sem distinguir maiúsculas): quantos servidores o têm e que versões existem."""
    q = request.GET.get("q", "").strip()
    kind = request.GET.get("kind", "")
    qs = _active_programs()
    if kind in dict(KINDS):
        qs = qs.filter(kind_filter(kind, "server__"))
    if q:
        qs = qs.filter(Q(name__icontains=q) | Q(publisher__icontains=q))
    groups = (qs.annotate(key=Lower("name")).values("key")
              .annotate(label=Min("name"), publisher=Min("publisher"), n_servers=Count("server", distinct=True))
              .order_by("-n_servers", "key"))
    page, keep = paginate(request, groups, per_page=50)
    keys = [g["key"] for g in page]
    versions = {}
    for row in (qs.annotate(key=Lower("name")).filter(key__in=keys).values("key", "version")
                .annotate(n=Count("server", distinct=True)).order_by("key", "version")):
        versions.setdefault(row["key"], []).append((row["version"] or "—", row["n"]))
    for g in page:
        v = versions.get(g["key"], [])
        g["versions"], g["more_versions"] = v[:6], max(len(v) - 6, 0)
    return render(request, "servidores/programs.html", {
        "page": page, "keep": keep, "q": q, "kind": kind, "kinds": KINDS, "n_servers": Server.objects.filter(is_active=True).count(),
        "n_programs": InstalledProgram.objects.filter(removed_at__isnull=True, server__is_active=True).count()})


def _program_rows(request):
    key = request.GET.get("name", "").strip().lower()
    version = request.GET.get("v", "").strip()
    scope = request.GET.get("scope", "")
    kind = request.GET.get("kind", "")
    qs = _active_programs().annotate(key=Lower("name")).filter(key=key).select_related("server")
    if kind in dict(KINDS):
        qs = qs.filter(kind_filter(kind, "server__"))
    all_versions = (qs.values("version").annotate(n=Count("server", distinct=True)).order_by("version"))
    if version == "—":
        qs = qs.filter(version="")
    elif version:
        qs = qs.filter(version__istartswith=version)
    if scope in InstalledProgram.Scope.values:
        qs = qs.filter(scope=scope)
    return key, qs.order_by("server__name"), list(all_versions), {"name": key, "v": version, "scope": scope, "kind": kind}


@perm_required(VIEW)
def program_detail(request):
    key, qs, versions, f = _program_rows(request)
    if not key:
        return redirect("servidores:programs")
    first = _active_programs().annotate(key=Lower("name")).filter(key=key).order_by("name").first()
    if first is None:
        return render(request, "servidores/program_detail.html", {"label": key, "filters": f, "page": None})
    page, keep = paginate(request, qs, per_page=50)
    return render(request, "servidores/program_detail.html", {
        "label": first.name, "publisher": first.publisher, "filters": f, "page": page, "keep": keep, "kinds": KINDS,
        "versions": [(v["version"] or "—", v["n"]) for v in versions]})


@perm_required(VIEW)
def program_export(request):
    key, qs, _, _ = _program_rows(request)
    resp = HttpResponse(content_type="text/csv; charset=utf-8")
    resp["Content-Disposition"] = 'attachment; filename="programa-servidores.csv"'
    resp.write("\ufeff")  # Excel reconhece UTF-8
    w = csv.writer(resp, delimiter=";")
    w.writerow(["Programa", "Servidor", "Tipo", "IP", "Versão", "Fabricante", "Data de instalação", "Âmbito", "Último contacto do servidor"])
    for p in qs:
        w.writerow([_csv_safe(x) for x in (
            p.name, p.server.name, p.server.kind_label, p.server.ip_address or "", p.version, p.publisher, p.install_date,
            p.get_scope_display(),
            timezone.localtime(p.server.last_report).strftime("%Y-%m-%d %H:%M") if p.server.last_report else "")])
    return resp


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


# ---------------------------------------------------------------- Vulnerabilidades

VIEW_VULN = "servidores.view_vulnerabilities"
MANAGE_VULN = "servidores.manage_vulnerabilities"


@perm_required(VIEW_VULN)
def vuln_list(request):
    items = []
    for v in Vulnerability.objects.all():
        v.counts = versions.summary(versions.matches(v))
        v.total = v.counts["servers"] + v.counts["pcs"] + v.counts["other"] + v.counts["unknown"]
        items.append(v)
    return render(request, "servidores/vulns.html", {"items": items})


def _vuln_rows(request, vuln):
    """Instalações afetadas, com filtro por tipo e por estado (afetada / versão não comparável)."""
    kind = request.GET.get("kind", "")
    state = request.GET.get("state", "")
    rows = versions.matches(vuln)
    if kind in dict(KINDS):
        rows = [(p, st) for p, st in rows if p.server.kind == kind]
    if state in (versions.AFFECTED, versions.UNKNOWN):
        rows = [(p, st) for p, st in rows if st == state]
    return rows, {"kind": kind, "state": state}


@perm_required(VIEW_VULN)
def vuln_detail(request, pk):
    vuln = get_object_or_404(Vulnerability, pk=pk)
    rows, f = _vuln_rows(request, vuln)
    page, keep = paginate(request, rows, per_page=50)
    summary = versions.summary(versions.matches(vuln))
    return render(request, "servidores/vuln_detail.html", {
        "vuln": vuln, "page": page, "keep": keep, "filters": f, "kinds": KINDS, "summary": summary,
        "fixed": not any(summary.values()), "emails": vuln.emails.all()[:5]})


@perm_required(VIEW_VULN)
def vuln_export(request, pk):
    vuln = get_object_or_404(Vulnerability, pk=pk)
    rows, _ = _vuln_rows(request, vuln)
    resp = HttpResponse(content_type="text/csv; charset=utf-8")
    resp["Content-Disposition"] = f'attachment; filename="vulnerabilidade-{vuln.pk}.csv"'
    resp.write("\ufeff")  # Excel reconhece UTF-8
    w = csv.writer(resp, delimiter=";")
    w.writerow(["Vulnerabilidade", "Computador", "Tipo", "IP", "Programa", "Versão instalada", "Estado", "Instalado desde",
                "Último contacto"])
    for p, st in rows:
        w.writerow([_csv_safe(x) for x in (
            vuln.title, p.server.name, p.server.kind_label, p.server.ip_address or "", p.name, p.version,
            "Afetado" if st == versions.AFFECTED else "Versão não comparável",
            timezone.localtime(p.first_seen).strftime("%Y-%m-%d"),
            timezone.localtime(p.server.last_report).strftime("%Y-%m-%d %H:%M") if p.server.last_report else "")])
    return resp


@perm_required(MANAGE_VULN)
def vuln_add(request):
    form = VulnerabilityForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        vuln = form.save(commit=False)
        vuln.created_by = request.user
        vuln.save()
        audit(request, "vulnerability_added", vuln.title, f"{vuln.severity}; {vuln.versions_label}", module=MODULE)
        messages.success(request, "Vulnerabilidade declarada.")
        return redirect("servidores:vuln", pk=vuln.pk)
    return render(request, "servidores/vuln_form.html", {"form": form, "vuln": None})


@perm_required(MANAGE_VULN)
def vuln_edit(request, pk):
    vuln = get_object_or_404(Vulnerability, pk=pk)
    form = VulnerabilityForm(request.POST or None, instance=vuln)
    if request.method == "POST" and form.is_valid():
        vuln = form.save()
        audit(request, "vulnerability_edited", vuln.title, f"{vuln.severity}; {vuln.versions_label}", module=MODULE)
        messages.success(request, "Vulnerabilidade atualizada.")
        return redirect("servidores:vuln", pk=vuln.pk)
    return render(request, "servidores/vuln_form.html", {"form": form, "vuln": vuln})


@perm_required(MANAGE_VULN)
@require_POST
def vuln_delete(request, pk):
    vuln = get_object_or_404(Vulnerability, pk=pk)
    title = vuln.title
    vuln.delete()
    audit(request, "vulnerability_deleted", title, "", module=MODULE)
    messages.success(request, "Vulnerabilidade apagada.")
    return redirect("servidores:vulns")


@perm_required(MANAGE_VULN)
def vuln_recipients(request):
    form = RecipientForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        r = form.save(commit=False)
        r.created_by = request.user
        r.save()
        audit(request, "vulnerability_recipient_added", r.email, "", module=MODULE)
        messages.success(request, "Destinatário adicionado.")
        return redirect("servidores:vuln_recipients")
    settings_ = VulnSettings.load()
    ok, blocked = vulnmail.usable_recipients()
    return render(request, "servidores/vuln_recipients.html", {
        "form": form, "recipients": VulnRecipient.objects.all(), "domains_form": DomainsForm(instance=settings_),
        "domains": settings_.domains, "blocked": blocked, "n_ok": len(ok), "logs": VulnEmailLog.objects.all()[:10]})


@perm_required(MANAGE_VULN)
@require_POST
def vuln_domains(request):
    form = DomainsForm(request.POST, instance=VulnSettings.load())
    if form.is_valid():
        form.save()
        audit(request, "vulnerability_domains_changed", "domínios permitidos", form.cleaned_data["allowed_domains"].replace("\n", ", "), module=MODULE)
        messages.success(request, "Domínios permitidos guardados.")
    else:
        messages.error(request, " ".join(e for errs in form.errors.values() for e in errs))
    return redirect("servidores:vuln_recipients")


@perm_required(MANAGE_VULN)
@require_POST
def vuln_recipient_toggle(request, pk):
    r = get_object_or_404(VulnRecipient, pk=pk)
    r.is_active = not r.is_active
    r.save(update_fields=["is_active"])
    audit(request, "vulnerability_recipient_changed", r.email, "ativo" if r.is_active else "desativado", module=MODULE)
    return redirect("servidores:vuln_recipients")


@perm_required(MANAGE_VULN)
@require_POST
def vuln_recipient_delete(request, pk):
    r = get_object_or_404(VulnRecipient, pk=pk)
    email = r.email
    r.delete()
    audit(request, "vulnerability_recipient_deleted", email, "", module=MODULE)
    return redirect("servidores:vuln_recipients")


@perm_required(MANAGE_VULN)
@require_POST
def vuln_send(request, pk):
    vuln = get_object_or_404(Vulnerability, pk=pk)
    ok, err, recipients = vulnmail.send_vulnerability(vuln, request.user.username)
    audit(request, "vulnerability_email_sent" if ok else "vulnerability_email_failed", vuln.title,
          f"{len(recipients)} destinatário(s)" + (f"; {err}" if err else ""), module=MODULE)
    if ok:
        messages.success(request, f"Resumo enviado a {len(recipients)} destinatário(s).")
    else:
        messages.error(request, f"Não foi enviado: {err}")
    return redirect("servidores:vuln", pk=vuln.pk)


@perm_required(MANAGE_VULN)
@require_POST
def vuln_test_email(request):
    ok, err, recipients = vulnmail.send_test(request.user.username)
    audit(request, "vulnerability_test_email", "teste", f"{len(recipients)} destinatário(s)" + (f"; {err}" if err else ""), module=MODULE)
    if ok:
        messages.success(request, f"E-mail de teste enviado a {len(recipients)} destinatário(s).")
    else:
        messages.error(request, f"Não foi enviado: {err}")
    return redirect("servidores:vuln_recipients")
