"""Administração da plataforma. Cada ficheiro trata de um assunto; aqui reúnem-se as páginas para os endereços."""
from .users import user_create, user_delete, user_edit, user_reset_password, user_unlock, users, users_force_password_change
from .groups import group_create, group_delete, group_edit, groups
from .certhub_admin import settings_page, token_revoke, tokens_all
from .notifications import notifications, notifications_run, notifications_test
from .audit_log import audit_export, audit_log
from .account import PasswordChange, account
from .modules_admin import module_image_reset, module_image_set, module_move, module_rename, module_toggle, modules_page

__all__ = [
    "PasswordChange",
    "account",
    "audit_export",
    "audit_log",
    "group_create",
    "group_delete",
    "group_edit",
    "groups",
    "module_image_reset",
    "module_image_set",
    "module_move",
    "module_rename",
    "module_toggle",
    "modules_page",
    "notifications",
    "notifications_run",
    "notifications_test",
    "settings_page",
    "token_revoke",
    "tokens_all",
    "user_create",
    "user_delete",
    "user_edit",
    "user_reset_password",
    "user_unlock",
    "users",
    "users_force_password_change",
]
