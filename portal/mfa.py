"""MFA por TOTP (app de autenticação): segredo cifrado, verificação sem reutilização e códigos de recuperação."""
import base64
import hashlib
import hmac
import os
import re
import secrets
import time

import pyotp
import segno
from cryptography.fernet import Fernet, InvalidToken, MultiFernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from django.conf import settings
from django.utils import timezone

from signing import filecrypt

from .models import RecoveryCode, SecuritySettings, UserProfile

ISSUER = "InfraHub"
PERIOD = 30
N_CODES = 8
_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"  # sem caracteres ambíguos (i, l, o, 0, 1)


# ------------------------------------------------------------------ segredo cifrado
def _fernet() -> MultiFernet:
    """Cifra com a 1.ª chave de INFRAHUB_FILE_KEY, se existir; decifra também com uma chave derivada da SECRET_KEY
    (assim o MFA funciona sem configuração extra e nada se perde se a INFRAHUB_FILE_KEY for definida mais tarde)."""
    keys = []
    for raw in os.environ.get(filecrypt.ENV_VAR, "").split(","):
        if raw.strip():
            try:
                keys.append(Fernet(raw.strip().encode()))
            except ValueError:
                pass
    derived = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"infrahub-mfa").derive(
        settings.SECRET_KEY.encode())
    keys.append(Fernet(base64.urlsafe_b64encode(derived)))
    return MultiFernet(keys)


def encrypt_secret(secret: str) -> str:
    return _fernet().encrypt(secret.encode()).decode()


def decrypt_secret(token: str) -> str:
    try:
        return _fernet().decrypt(token.encode()).decode()
    except InvalidToken as exc:
        raise ValueError("Não foi possível decifrar o segredo do MFA (chave alterada?).") from exc


# ------------------------------------------------------------------------- TOTP
def new_secret() -> str:
    return pyotp.random_base32()


def provisioning_uri(secret: str, username: str) -> str:
    return pyotp.TOTP(secret, interval=PERIOD).provisioning_uri(name=username, issuer_name=ISSUER)


def qr_data_uri(uri: str) -> str:
    """Código QR como imagem SVG embebida (data URI): não vai à rede e não é HTML da página."""
    return segno.make(uri, error="m").svg_data_uri(scale=5, border=4, dark="#0b1a33", light="#ffffff")


def format_secret(secret: str) -> str:
    return " ".join(secret[i:i + 4] for i in range(0, len(secret), 4))


def match_step(secret: str, code: str, last_step: int = 0, now: float | None = None) -> int | None:
    """Devolve o passo (janela de 30 s) a que o código corresponde, ou None. Aceita ±1 passo e nunca um passo já usado."""
    code = re.sub(r"\s", "", code or "")
    if not (len(code) == 6 and code.isdigit()):
        return None
    totp = pyotp.TOTP(secret, interval=PERIOD)
    current = int((now if now is not None else time.time()) // PERIOD)
    for step in (current, current - 1, current + 1):
        if step > last_step and hmac.compare_digest(totp.at(step * PERIOD), code):
            return step
    return None


def verify_and_consume(user, code: str) -> bool:
    """Valida o código TOTP do utilizador e marca o passo como usado (um código só serve uma vez)."""
    profile = UserProfile.for_user(user)
    if not (profile.mfa_enabled and profile.mfa_secret):
        return False
    step = match_step(decrypt_secret(profile.mfa_secret), code, profile.mfa_last_step)
    if step is None:
        return False
    return bool(UserProfile.objects.filter(pk=profile.pk, mfa_last_step__lt=step).update(mfa_last_step=step))


# --------------------------------------------------------- códigos de recuperação
def _hash_code(code: str) -> str:
    return hashlib.sha256(re.sub(r"[\s-]", "", code or "").lower().encode()).hexdigest()


def new_recovery_codes(user) -> list[str]:
    """Substitui os códigos do utilizador por N novos e devolve-os em claro (só nesta altura)."""
    RecoveryCode.objects.filter(user=user).delete()
    codes = ["".join(secrets.choice(_ALPHABET) for _ in range(10)) for _ in range(N_CODES)]
    RecoveryCode.objects.bulk_create([RecoveryCode(user=user, code_hash=_hash_code(c)) for c in codes])
    return [f"{c[:5]}-{c[5:]}" for c in codes]


def use_recovery_code(user, code: str) -> bool:
    h = _hash_code(code)
    for rc in RecoveryCode.objects.filter(user=user, code_hash=h, used_at__isnull=True):
        if RecoveryCode.objects.filter(pk=rc.pk, used_at__isnull=True).update(used_at=timezone.now()):
            return True
    return False


def remaining_codes(user) -> int:
    return RecoveryCode.objects.filter(user=user, used_at__isnull=True).count()


# ------------------------------------------------------------------ estado
def has_mfa(user) -> bool:
    return UserProfile.objects.filter(user=user, mfa_enabled=True).exists()


def is_required() -> bool:
    return SecuritySettings.load().mfa_required


def enable(user, secret: str, step: int):
    profile = UserProfile.for_user(user)
    profile.mfa_enabled, profile.mfa_secret = True, encrypt_secret(secret)
    profile.mfa_last_step, profile.mfa_enabled_at = step, timezone.now()
    profile.save(update_fields=["mfa_enabled", "mfa_secret", "mfa_last_step", "mfa_enabled_at"])
    return new_recovery_codes(user)


def disable(user) -> bool:
    """Remove o MFA e os códigos de recuperação. Devolve True se estava ativo."""
    was = has_mfa(user)
    UserProfile.objects.filter(user=user).update(mfa_enabled=False, mfa_secret="", mfa_last_step=0, mfa_enabled_at=None)
    RecoveryCode.objects.filter(user=user).delete()
    return was
