"""Registo de logins na auditoria (para o SIEM): sucesso, falha e fim de sessão. Nunca guarda palavras-passe."""
import re
import time

from django.contrib.auth import get_user_model
from django.contrib.auth.signals import user_logged_in, user_logged_out, user_login_failed
from django.dispatch import receiver

from . import lockout
from .audit import ADMIN_MODULE
from .clientip import client_ip
from .middleware import SESSION_LOGIN_KEY
from .models import AuditEvent

_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def _log(user, action, target, request, detail=""):
    AuditEvent.objects.create(
        user=user, username=user.username if user else "", action=action, target=target[:255], detail=detail,
        ip_address=client_ip(request) if request is not None else None, module=ADMIN_MODULE,
    )


@receiver(user_logged_in)
def on_login(sender, request, user, **kwargs):
    lockout.reset_failures(user)
    if request is not None and hasattr(request, "session"):
        request.session[SESSION_LOGIN_KEY] = time.time()
    _log(user, "login_success", user.username, request)


@receiver(user_login_failed)
def on_login_failed(sender, credentials, request=None, **kwargs):
    # o nome tentado vai para o «alvo» (não para o utilizador), porque pode não existir ou ser lixo
    tried = _CONTROL.sub("", str(credentials.get("username", "")))[:150]
    ip = client_ip(request) if request is not None else None
    known = get_user_model().objects.filter(username=tried).first() if tried else None
    detail = "conta bloqueada" if known is not None and lockout.is_locked(known) else ""
    _log(None, "login_failed", tried or "(vazio)", request, detail)
    lockout.register_failure(tried, ip)


@receiver(user_logged_out)
def on_logout(sender, request, user, **kwargs):
    if user is not None:
        _log(user, "logout", user.username, request)
