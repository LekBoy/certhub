from .clientip import client_ip
from .models import AuditEvent

ADMIN_MODULE = "admin"

# Ações conhecidas -> módulo. Módulos novos passam `module=` ao registar (ver docs/modules.md).
_PREFIXES = {
    "certificate_": "certhub", "inventory_": "certhub", "token_": "certhub", "settings_": "certhub",
    "notifications_": "certhub", "file_": "certhub",
    "api_": "certhub",
    "login_": ADMIN_MODULE, "logout": ADMIN_MODULE, "user_": ADMIN_MODULE, "password_": ADMIN_MODULE, "group_": ADMIN_MODULE, "module_": ADMIN_MODULE,
}


def module_of(action: str, path: str = "") -> str:
    for prefix, key in _PREFIXES.items():
        if action.startswith(prefix):
            return key
    from . import modules

    m = modules.module_for_path(path) if path else None
    return m.key if m else ADMIN_MODULE


def record_event(user, action: str, target: str = "", detail: str = "", ip=None, module: str | None = None):
    return AuditEvent.objects.create(
        user=user, username=user.username if user else "", action=action, target=target[:255], detail=detail,
        ip_address=ip or None, module=module or module_of(action),
    )


def audit(request, action: str, target: str = "", detail: str = "", module: str | None = None):
    user = request.user if getattr(request, "user", None) and request.user.is_authenticated else None
    return record_event(user, action, target, detail, client_ip(request),
                        module or module_of(action, request.path))
