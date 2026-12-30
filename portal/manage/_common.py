"""Peças partilhadas pelas páginas de administração."""
import secrets



from ..models import UserProfile
from ..permissions import has_admin



class Lockout(Exception):
    pass


def _check_not_locked_out():
    if not has_admin():
        raise Lockout


LOCKOUT_MSG = "Operação cancelada: ficaria sem nenhum utilizador ativo capaz de gerir utilizadores."


def _temp_password(user) -> str:
    raw = secrets.token_urlsafe(12)
    user.set_password(raw)
    user.save(update_fields=["password"])
    profile = UserProfile.for_user(user)
    profile.must_change_password = True
    profile.save(update_fields=["must_change_password"])
    return raw


def _can_edit_user(actor, target) -> bool:
    return actor.is_superuser or not target.is_superuser

