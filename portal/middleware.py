from django.core.exceptions import PermissionDenied
from django.shortcuts import redirect
from django.urls import reverse

import time
from urllib.parse import urlencode

from django.conf import settings
from django.contrib.auth import logout

from . import mfa, modules
from .audit import audit

SESSION_LOGIN_KEY = "login_at"


class SessionLimitMiddleware:
    """Duração máxima da sessão desde o login (a inatividade trata-a o próprio cookie de sessão).
    Sessões anteriores a esta regra (sem marca de login) recebem a marca no primeiro pedido."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        user = getattr(request, "user", None)
        if user is not None and user.is_authenticated:
            now = time.time()
            started = request.session.get(SESSION_LOGIN_KEY)
            if started is None:
                request.session[SESSION_LOGIN_KEY] = now
            elif now - started > settings.SESSION_MAX_HOURS * 3600:
                audit(request, "session_expired", user.username, f"duração máxima de {settings.SESSION_MAX_HOURS} h")
                logout(request)
                query = urlencode({"next": request.get_full_path(), "expired": 1})
                return redirect(f"{settings.LOGIN_URL}?{query}")
        return self.get_response(request)


class ForcePasswordChangeMiddleware:
    """Utilizadores com palavra-passe temporária só podem trocar a palavra-passe ou sair."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        user = getattr(request, "user", None)
        if user is not None and user.is_authenticated:
            profile = getattr(user, "profile", None)
            if profile is not None and profile.must_change_password:
                allowed = (reverse("portal:password"), reverse("portal:logout"))
                if request.path not in allowed and not request.path.startswith("/static/"):
                    return redirect("portal:password")
        return self.get_response(request)


class MFARequiredMiddleware:
    """Com o MFA obrigatório, quem ainda não o configurou só pode configurá-lo (ou sair)."""

    ALLOWED = ("/account/mfa/", "/logout/", "/static/")

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        user = getattr(request, "user", None)
        if user is not None and user.is_authenticated and not request.path.startswith(self.ALLOWED):
            profile = getattr(user, "profile", None)
            pending_password = profile is not None and profile.must_change_password  # primeiro a troca de palavra-passe
            if not pending_password and not (profile is not None and profile.mfa_enabled) and mfa.is_required():
                return redirect("portal:mfa_setup")
        return self.get_response(request)


class ModuleAccessMiddleware:
    """Os endereços de um módulo (ex.: /certhub/…) exigem acesso a esse módulo e o módulo ligado.
    Sem sessão, deixa passar: são as vistas que redirecionam para o login."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        module = modules.module_for_path(request.path)
        user = getattr(request, "user", None)
        if module and user is not None and user.is_authenticated and not modules.user_can_access(user, module):
            raise PermissionDenied
        return self.get_response(request)
