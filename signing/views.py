from django.contrib.auth.decorators import login_required, permission_required
from django.http import HttpResponse, JsonResponse
from django.shortcuts import render
from django.utils import timezone
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST

from portal import ratelimit
from portal.audit import record_event
from portal.clientip import client_ip

from .models import SigningCertificate, SigningToken, SiteSettings
from .service import LimitReached, RejectedUpload, sign_upload
from .signer import SigningError


def _download(name, content, digest):
    resp = HttpResponse(content, content_type="application/octet-stream")
    resp["Content-Disposition"] = f'attachment; filename="{name}"'
    resp["X-Signed-SHA256"] = digest
    return resp


@login_required
@permission_required("signing.can_sign", raise_exception=True)
def sign_page(request):
    site = SiteSettings.load()
    certs = SigningCertificate.usable_for(request.user)
    error = None
    if request.method == "POST":
        uploaded = request.FILES.get("file")
        cert = next((c for c in certs if str(c.pk) == request.POST.get("certificate")), None)
        if not uploaded or not cert:
            error = "Escolha um ficheiro e um certificado válido."
        else:
            try:
                return _download(*sign_upload(uploaded, request.user, cert, via_api=False, ip=client_ip(request)))
            except (RejectedUpload, SigningError) as exc:
                error = str(exc)
        if request.headers.get("X-Requested-With") == "fetch":
            return JsonResponse({"error": error}, status=400)
    return render(request, "signing/sign.html", {
        "certificates": certs, "error": error,
        "allowed_extensions": sorted(site.extensions), "max_mb": site.max_upload_mb,
    })


def _token_user(request):
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        return None
    token = SigningToken.objects.select_related("user").filter(
        token_hash=SigningToken.hash_token(header[7:].strip())
    ).first()
    if not token or not token.valid or not token.user.is_active or not token.user.has_perm("signing.can_sign"):
        return None
    from portal import modules

    if not modules.user_can_access(token.user, modules.get("certhub")):  # sem acesso ao módulo (ou desligado)
        return None
    token.last_used = timezone.now()
    token.save(update_fields=["last_used"])
    return token.user


def _too_many(message, wait):
    resp = JsonResponse({"error": message}, status=429)
    resp["Retry-After"] = str(wait)
    return resp


@csrf_exempt
@require_POST
def sign_api(request):
    """curl -H "Authorization: Bearer <token>" -F file=@Foo.dll [-F certificate=<id>] -o Foo.signed.dll URL"""
    ip = client_ip(request)
    if ratelimit.ip_blocked(ip):  # demasiados tokens inválidos deste IP: nem se olha para o token
        return _too_many("Demasiadas tentativas com token inválido. Tente novamente dentro de alguns minutos.", 900)
    user = _token_user(request)
    if user is None:
        record_event(None, "api_auth_failed", "API", "token inválido, expirado ou sem permissão", ip, module="certhub")
        if ratelimit.register_auth_failure(ip):
            record_event(None, "api_ip_blocked", ip or "", f"{ratelimit.FAIL_MAX} tokens inválidos em 15 minutos", ip,
                         module="certhub")
        return JsonResponse({"error": "Token inválido, expirado ou sem permissão."}, status=401)
    allowed, wait = ratelimit.allow_request(user.pk)
    if not allowed:
        if ratelimit.first_limit_hit(user.pk):
            record_event(user, "api_rate_limited", user.username, f"mais de {ratelimit.REQ_MAX} pedidos por minuto", ip,
                         module="certhub")
        return _too_many(f"Limite de {ratelimit.REQ_MAX} pedidos por minuto excedido.", wait)
    uploaded = request.FILES.get("file")
    if not uploaded:
        return JsonResponse({"error": "Campo multipart 'file' em falta."}, status=400)
    certs = SigningCertificate.usable_for(user)
    wanted = request.POST.get("certificate", "")
    if wanted.isdigit():
        cert = next((c for c in certs if c.pk == int(wanted)), None)
    else:
        cert = certs[0] if len(certs) == 1 else None
    if cert is None:
        return JsonResponse({"error": "Indique 'certificate' (id) de um certificado a que tem acesso."}, status=400)
    try:
        return _download(*sign_upload(uploaded, user, cert, via_api=True, ip=client_ip(request)))
    except LimitReached as exc:
        return JsonResponse({"error": str(exc)}, status=429)
    except RejectedUpload as exc:
        return JsonResponse({"error": str(exc)}, status=400)
    except SigningError as exc:
        return JsonResponse({"error": f"Falha na assinatura: {exc}"}, status=500)
