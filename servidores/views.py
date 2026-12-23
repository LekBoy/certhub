from django.contrib import messages
from django.db.models import Count, Q
from django.http import JsonResponse
from django.shortcuts import redirect, render
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST
from django.utils import timezone

from portal import modules, ratelimit
from portal.audit import audit, record_event
from portal.clientip import client_ip
from portal.pagination import paginate
from portal.permissions import perm_required

from . import importer, reports
from .forms import ServerForm
from .models import ReportToken, Server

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


@perm_required("servidores.view_server")
def server_list(request):
    qs = Server.objects.filter(is_active=True).annotate(
        n_programs=Count("programs", filter=Q(programs__removed_at__isnull=True))).order_by("name")
    q = request.GET.get("q", "").strip()
    if q:
        qs = qs.filter(Q(name__icontains=q) | Q(ip_address__startswith=q))
    page, keep = paginate(request, qs)
    return render(request, "servidores/list.html", {"servers": page, "page": page, "keep": keep, "q": q,
                                                     "total": Server.objects.filter(is_active=True).count()})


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
