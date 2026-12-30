"""API de relatórios dos computadores (recebe o JSON enviado pelo script)."""

from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST
from django.utils import timezone

from portal import modules, ratelimit
from portal.audit import record_event
from portal.clientip import client_ip

from .. import reports
from ..models import ReportToken, Server
from ._common import MODULE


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
