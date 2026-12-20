import time

from django.contrib import messages
from django.contrib.auth import get_user_model, login
from django.contrib.auth.decorators import login_required
from django.core.paginator import Paginator
from django.db.models import Exists, OuterRef
from django.shortcuts import get_object_or_404, redirect, render
from django.utils.http import url_has_allowed_host_and_scheme
from django.views.decorators.http import require_POST

from . import lockout, mfa
from .audit import audit, record_event
from .clientip import client_ip
from .manage import _can_edit_user
from .models import SecuritySettings, UserProfile
from .pagination import paginate
from .permissions import perm_required

PENDING_KEY = "mfa_pending"
PENDING_SECONDS = 300
SETUP_KEY = "mfa_setup_secret"


# ------------------------------------------------------------ 2.º passo do login
def begin_login(request, user, next_url: str):
    """A palavra-passe está certa mas falta o código: guarda o pedido na sessão (sem iniciar sessão)."""
    request.session.flush()
    request.session[PENDING_KEY] = {"uid": user.pk, "backend": user.backend, "ts": time.time(), "next": next_url}
    return redirect("portal:login_mfa")


def _pending(request):
    data = request.session.get(PENDING_KEY)
    if not data or time.time() - data.get("ts", 0) > PENDING_SECONDS:
        request.session.pop(PENDING_KEY, None)
        return None, None
    user = get_user_model().objects.filter(pk=data["uid"], is_active=True).first()
    return data, user


def login_mfa(request):
    data, user = _pending(request)
    if user is None or lockout.is_locked(user):
        request.session.pop(PENDING_KEY, None)
        return redirect("portal:login")
    ip = client_ip(request)
    if lockout.ip_blocked(ip):
        return render(request, "registration/mfa_login.html", {"ip_blocked": True}, status=429)
    error = None
    if request.method == "POST":
        code = request.POST.get("code", "").strip()
        used_recovery = False
        ok = mfa.verify_and_consume(user, code)
        if not ok and not code.replace(" ", "").isdigit():
            ok = used_recovery = mfa.use_recovery_code(user, code)
        if ok:
            request.session.pop(PENDING_KEY, None)
            login(request, user, backend=data["backend"])
            if used_recovery:
                record_event(user, "mfa_recovery_used", user.username,
                             f"restam {mfa.remaining_codes(user)} código(s)", ip, module="admin")
            nxt = data.get("next") or "/"
            if not url_has_allowed_host_and_scheme(nxt, allowed_hosts={request.get_host()}, require_https=request.is_secure()):
                nxt = "/"
            return redirect(nxt)
        record_event(user, "mfa_failed", user.username, "", ip, module="admin")
        lockout.register_failure(user.username, ip)
        if lockout.is_locked(user):
            request.session.pop(PENDING_KEY, None)
            return redirect("portal:login")
        error = "Código inválido."
    return render(request, "registration/mfa_login.html", {"error": error})


# ---------------------------------------------------------- configuração (conta)
@login_required
def mfa_setup(request):
    user = request.user
    profile = UserProfile.for_user(user)
    ctx = {"enabled": profile.mfa_enabled, "required": mfa.is_required(), "remaining": mfa.remaining_codes(user)}
    if request.method == "POST":
        action = request.POST.get("action")
        if action == "enable" and not profile.mfa_enabled:
            secret = request.session.get(SETUP_KEY)
            step = mfa.match_step(secret, request.POST.get("code", "")) if secret else None
            if step is None:
                ctx["error"] = "Código inválido. Confirme a hora do telemóvel e tente de novo."
            else:
                codes = mfa.enable(user, secret, step)
                request.session.pop(SETUP_KEY, None)
                audit(request, "mfa_enabled", user.username, module="admin")
                return render(request, "portal/mfa_setup.html", {**ctx, "enabled": True, "codes": codes,
                                                                 "remaining": len(codes)})
        elif action in ("regenerate", "disable") and profile.mfa_enabled:
            if not user.check_password(request.POST.get("password", "")):
                ctx["error"] = "Palavra-passe incorreta."
            elif action == "regenerate":
                codes = mfa.new_recovery_codes(user)
                audit(request, "mfa_recovery_regenerated", user.username, module="admin")
                return render(request, "portal/mfa_setup.html", {**ctx, "codes": codes, "remaining": len(codes)})
            elif mfa.is_required():
                ctx["error"] = "O MFA é obrigatório; não pode ser desativado."
            elif not mfa.verify_and_consume(user, request.POST.get("code", "")):
                ctx["error"] = "Código inválido."
            else:
                mfa.disable(user)
                audit(request, "mfa_disabled", user.username, module="admin")
                messages.success(request, "MFA desativado.")
                return redirect("portal:mfa_setup")
    if not profile.mfa_enabled:
        secret = request.session.get(SETUP_KEY)
        if not secret:
            secret = request.session[SETUP_KEY] = mfa.new_secret()
        ctx.update({"qr": mfa.qr_data_uri(mfa.provisioning_uri(secret, user.username)),
                    "secret_text": mfa.format_secret(secret)})
    return render(request, "portal/mfa_setup.html", ctx)


# ------------------------------------------------------------- administração
@perm_required("portal.manage_users")
def security_page(request):
    User = get_user_model()
    active = User.objects.filter(is_active=True)
    without = active.annotate(has=Exists(UserProfile.objects.filter(user=OuterRef("pk"), mfa_enabled=True))) \
        .filter(has=False).order_by("username")
    page, keep = paginate(request, without, 15)
    return render(request, "portal/security.html", {
        "settings": SecuritySettings.load(), "n_active": active.count(),
        "n_mfa": UserProfile.objects.filter(user__is_active=True, mfa_enabled=True).count(),
        "page": page, "keep": keep,
    })


@perm_required("portal.manage_users")
@require_POST
def security_mfa_required(request):
    cfg = SecuritySettings.load()
    cfg.mfa_required = request.POST.get("required") == "1"
    cfg.save()
    audit(request, "mfa_requirement_changed", "MFA obrigatório", "ligado" if cfg.mfa_required else "desligado",
          module="admin")
    messages.success(request, "MFA obrigatório para todos." if cfg.mfa_required else "MFA deixou de ser obrigatório.")
    return redirect("portal:security")


@perm_required("portal.manage_users")
@require_POST
def user_mfa_reset(request, pk):
    target = get_object_or_404(get_user_model(), pk=pk)
    if not _can_edit_user(request.user, target):
        messages.error(request, "Só um superadministrador pode alterar outro superadministrador.")
        return redirect("portal:users")
    if mfa.disable(target):
        audit(request, "mfa_reset", target.username, module="admin")
        messages.success(request, f"MFA de «{target.username}» removido. Terá de o configurar de novo.")
    return redirect("portal:user_edit", pk=pk)
