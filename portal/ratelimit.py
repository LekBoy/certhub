"""Limites de pedidos da API de assinatura (por IP para tokens inválidos, por utilizador para pedidos válidos)."""
import datetime
import os

from django.utils import timezone

from .models import RateEvent

FAIL_MAX = int(os.environ.get("INFRAHUB_API_FAIL_MAX", "20"))  # tokens inválidos por IP
FAIL_WINDOW = datetime.timedelta(minutes=15)
REQ_MAX = int(os.environ.get("INFRAHUB_API_RATE_PER_MIN", "60"))  # pedidos por utilizador e por minuto
REQ_WINDOW = datetime.timedelta(minutes=1)
KEEP = datetime.timedelta(hours=1)


def _count(key, window) -> int:
    return RateEvent.objects.filter(key=key, created_at__gte=timezone.now() - window).count()


def _purge():
    RateEvent.objects.filter(created_at__lt=timezone.now() - KEEP).delete()


def ip_blocked(ip) -> bool:
    return bool(ip) and _count(f"apifail:{ip}", FAIL_WINDOW) >= FAIL_MAX


def register_auth_failure(ip) -> bool:
    """Conta um token inválido. Devolve True se, com este, o IP acabou de passar o limite."""
    if not ip:
        return False
    _purge()
    RateEvent.objects.create(key=f"apifail:{ip}")
    return _count(f"apifail:{ip}", FAIL_WINDOW) == FAIL_MAX


def allow_request(user_id) -> tuple[bool, int]:
    """Conta um pedido válido. Devolve (permitido, segundos a esperar). Pedidos recusados não contam."""
    key = f"apireq:{user_id}"
    if _count(key, REQ_WINDOW) >= REQ_MAX:
        return False, int(REQ_WINDOW.total_seconds())
    RateEvent.objects.create(key=key)
    return True, 0


def first_limit_hit(user_id) -> bool:
    """True só na 1.ª recusa de cada minuto (para a Auditoria não encher)."""
    key = f"apilimited:{user_id}"
    if _count(key, REQ_WINDOW):
        return False
    RateEvent.objects.create(key=key)
    return True
