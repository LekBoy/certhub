"""Bloqueio de logins: 3 falhas seguidas bloqueiam a conta até um administrador a desbloquear; 20 falhas do mesmo IP
em 15 minutos bloqueiam esse IP durante 15 minutos."""
import datetime

from django.contrib.auth import get_user_model
from django.db.models import F
from django.utils import timezone

from .audit import record_event
from .models import LoginFailure, UserProfile

MAX_FAILURES = 3
IP_MAX_FAILURES = 20
IP_WINDOW = datetime.timedelta(minutes=15)
KEEP = datetime.timedelta(days=1)


def is_locked(user) -> bool:
    return UserProfile.objects.filter(user=user, locked_at__isnull=False).exists()


def ip_blocked(ip) -> bool:
    if not ip:
        return False
    since = timezone.now() - IP_WINDOW
    return LoginFailure.objects.filter(ip_address=ip, created_at__gte=since).count() >= IP_MAX_FAILURES


def register_failure(username: str, ip) -> None:
    """Conta uma tentativa falhada contra o IP e, se o nome existir e a conta estiver ativa, contra a conta."""
    if ip:
        LoginFailure.objects.filter(created_at__lt=timezone.now() - KEEP).delete()
        LoginFailure.objects.create(ip_address=ip)
        since = timezone.now() - IP_WINDOW
        if LoginFailure.objects.filter(ip_address=ip, created_at__gte=since).count() == IP_MAX_FAILURES:
            record_event(None, "login_ip_blocked", ip, f"{IP_MAX_FAILURES} falhas em 15 minutos", ip, module="admin")
    user = get_user_model().objects.filter(username=username, is_active=True).first()
    if user is None:
        return
    profile = UserProfile.for_user(user)
    if profile.locked_at is not None:
        return
    UserProfile.objects.filter(pk=profile.pk).update(failed_logins=F("failed_logins") + 1)
    profile.refresh_from_db()
    if profile.failed_logins >= MAX_FAILURES:
        if UserProfile.objects.filter(pk=profile.pk, locked_at__isnull=True).update(locked_at=timezone.now()):
            record_event(user, "account_locked", user.username, f"{MAX_FAILURES} tentativas falhadas seguidas", ip,
                         module="admin")


def reset_failures(user) -> None:
    UserProfile.objects.filter(user=user, locked_at__isnull=True, failed_logins__gt=0).update(failed_logins=0)


def unlock(user) -> bool:
    """Desbloqueia e repõe a contagem. Devolve True se a conta estava bloqueada."""
    was_locked = is_locked(user)
    UserProfile.objects.filter(user=user).update(locked_at=None, failed_logins=0)
    return was_locked
