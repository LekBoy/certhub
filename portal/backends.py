from django.contrib.auth.backends import ModelBackend

from . import lockout, modules


class ModuleAccessBackend(ModelBackend):
    """As permissões de um módulo só valem com o acesso a esse módulo (e com o módulo ligado)."""

    def authenticate(self, request, username=None, password=None, **kwargs):
        user = super().authenticate(request, username=username, password=password, **kwargs)
        # conta bloqueada: nem com a palavra-passe certa (e com a mesma resposta genérica). As sessões já abertas não são afetadas.
        return None if user is not None and lockout.is_locked(user) else user

    def has_perm(self, user_obj, perm, obj=None):
        if not super().has_perm(user_obj, perm, obj):
            return False
        module = modules.module_for_permission(perm)
        if module is None:
            return True
        if not modules.is_enabled(module, user_obj):
            return False
        return perm == module.access_perm or super().has_perm(user_obj, module.access_perm)
