import os
import re

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError

OK, WARN, ERR = "OK", "AVISO", "ERRO"
ONE_YEAR = 31536000


def _web_config_env(text: str) -> dict[str, str]:
    """Variáveis definidas no web.config (<environmentVariable name=... value=...>): só existem dentro do IIS,
    não na consola onde este comando corre."""
    return dict(re.findall(r'<environmentVariable\s+name="([^"]+)"\s+value="([^"]*)"', text))


def _read_web_config() -> str:
    path = settings.BASE_DIR / "web.config"
    return path.read_text(errors="ignore") if path.exists() else ""


def check_debug():
    if settings.DEBUG:
        return [(ERR, "Modo de depuração ligado", "Tirar DJANGO_DEBUG do .env: mostra erros detalhados a qualquer pessoa.")]
    return [(OK, "Modo de depuração desligado", "")]


def check_secret_key():
    key = settings.SECRET_KEY
    if key.startswith("django-insecure") or len(key) < 32:
        return [(ERR, "Chave secreta fraca", "Gerar uma chave nova e longa para DJANGO_SECRET_KEY (nunca a de desenvolvimento).")]
    if len(key) < 50:
        return [(WARN, "Chave secreta curta", "Recomenda-se 50 ou mais caracteres aleatórios.")]
    return [(OK, "Chave secreta com bom tamanho", "")]


def check_allowed_hosts():
    hosts = settings.ALLOWED_HOSTS
    if "*" in hosts:
        return [(ERR, "ALLOWED_HOSTS aceita qualquer nome", "Indicar só o nome do site em DJANGO_ALLOWED_HOSTS.")]
    if set(hosts) <= {"localhost", "127.0.0.1"}:
        return [(WARN, "ALLOWED_HOSTS só tem localhost", "Em produção, indicar o nome do site em DJANGO_ALLOWED_HOSTS.")]
    return [(OK, "ALLOWED_HOSTS definido", ", ".join(hosts))]


def check_https(web_config_text: str):
    """Esta consola não é o IIS: o HTTPS pode estar ligado só no web.config, e então calculam-se os valores efetivos.
    No IIS as variáveis do web.config já estão no processo e o .env não as substitui."""
    env = {**os.environ, **_web_config_env(web_config_text)}
    cookies_secure = settings.SESSION_COOKIE_SECURE and settings.CSRF_COOKIE_SECURE
    ssl_redirect = getattr(settings, "SECURE_SSL_REDIRECT", False)
    hsts = getattr(settings, "SECURE_HSTS_SECONDS", 0)
    from_web_config = False
    if not cookies_secure and env.get("DJANGO_BEHIND_HTTPS") == "1":
        cookies_secure, from_web_config = True, True
        ssl_redirect = env.get("DJANGO_SSL_REDIRECT", "1") == "1"
        hsts = int(env.get("DJANGO_HSTS_SECONDS", "3600") or 0)

    results = []
    if cookies_secure:
        results.append((OK, "Cookies de sessão e CSRF só por HTTPS", "(valor lido do web.config)" if from_web_config else ""))
    else:
        results.append((ERR, "Cookies sem a marca Secure",
                        "Atrás de HTTPS, definir DJANGO_BEHIND_HTTPS=1 (no .env ou no web.config)."))
    if not ssl_redirect:
        results.append((WARN, "Sem redirecionamento http para https na aplicação",
                        "Normal se o IIS já o faz (DJANGO_SSL_REDIRECT=0). Confirme que não há binding http aberto."))
    if hsts >= ONE_YEAR:
        results.append((OK, "HSTS de pelo menos 1 ano", ""))
    elif hsts > 0:
        results.append((WARN, f"HSTS curto ({hsts} s)", "Com tudo estável, subir DJANGO_HSTS_SECONDS (ex.: 31536000 = 1 ano)."))
    else:
        results.append((WARN, "HSTS desligado", "Definir DJANGO_HSTS_SECONDS quando o site estiver só em HTTPS."))
    return results


def check_database():
    if "sqlite" in settings.DATABASES["default"]["ENGINE"]:
        return [(WARN, "Base de dados SQLite", "Em produção usar PostgreSQL (DB_ENGINE=postgresql).")]
    return [(OK, "Base de dados PostgreSQL", "")]


def check_django_admin():
    if settings.DJANGO_ADMIN_ENABLED:
        return [(WARN, "Django admin ligado", "Só para emergências: apagar INFRAHUB_ENABLE_DJANGO_ADMIN e reiniciar o pool.")]
    return [(OK, "Django admin desligado", "")]


def check_file_key():
    if os.environ.get("INFRAHUB_FILE_KEY", "").strip():
        return [(OK, "INFRAHUB_FILE_KEY definida", "")]
    return [(WARN, "INFRAHUB_FILE_KEY não definida",
             "Os segredos do MFA usam uma chave derivada da chave secreta; defina uma chave própria (ver docs/seguranca.md).")]


def check_web_config(web_config_text: str):
    if not web_config_text:
        return []
    results = []
    if "--trusted-proxy" in web_config_text:
        results.append((OK, "web.config com IP real do cliente (--trusted-proxy)", ""))
    else:
        results.append((WARN, "web.config sem --trusted-proxy",
                        "A auditoria regista 127.0.0.1 em vez do IP real (docs/seguranca.md, ponto 1)."))
    if "--url-scheme=https" not in web_config_text:
        results.append((WARN, "web.config sem --url-scheme=https", "Atrás de HTTPS, o waitress deve receber --url-scheme=https."))
    return results


def check_password_length():
    validators = [v for v in settings.AUTH_PASSWORD_VALIDATORS if v["NAME"].endswith("MinimumLengthValidator")]
    if validators and validators[0].get("OPTIONS", {}).get("min_length", 8) >= 12:
        return [(OK, "Palavras-passe com 12 ou mais caracteres", "")]
    return [(ERR, "Palavra-passe mínima abaixo de 12 caracteres", "")]


def check_session():
    limits = f"{settings.SESSION_IDLE_MINUTES} min de inatividade, {settings.SESSION_MAX_HOURS} h no máximo"
    if settings.SESSION_COOKIE_AGE > 3600 or settings.SESSION_MAX_HOURS > 12:
        return [(WARN, "Sessão longa", f"{limits}.")]
    return [(OK, f"Sessão: {limits}", "")]


def check_mfa():
    from django.contrib.auth import get_user_model

    from portal import mfa
    from portal.models import UserProfile

    required = mfa.is_required()
    results = [(OK, "MFA obrigatório para todos", "")] if required else [
        (WARN, "MFA opcional", "Em Administração → Segurança pode torná-lo obrigatório.")]
    users = get_user_model().objects.filter(is_active=True)
    with_mfa = set(UserProfile.objects.filter(mfa_enabled=True).values_list("user_id", flat=True))
    superusers = [u.username for u in users.filter(is_superuser=True) if u.pk not in with_mfa]
    if superusers:
        results.append((WARN, "Superadministradores sem MFA", ", ".join(superusers)))
    without_mfa = users.exclude(pk__in=with_mfa).count()
    if without_mfa:
        results.append((OK if required else WARN, f"{without_mfa} utilizador(es) ativo(s) sem MFA", ""))
    return results


def run_checks() -> list[tuple[str, str, str]]:
    """Devolve [(nível, título, detalhe)]. Só lê configuração; não altera nada."""
    web_config_text = _read_web_config()
    return [
        *check_debug(), *check_secret_key(), *check_allowed_hosts(), *check_https(web_config_text),
        *check_database(), *check_django_admin(), *check_file_key(), *check_web_config(web_config_text),
        *check_password_length(), *check_session(), *check_mfa(),
    ]


class Command(BaseCommand):
    help = "Verifica a configuração de segurança do servidor (debug, chave, HTTPS, cookies, MFA, admin…). Sai com erro se houver ERRO."

    def handle(self, *args, **options):
        results = run_checks()
        for level, title, detail in results:
            line = f"[{level:<5}] {title}"
            style = {OK: self.style.SUCCESS, WARN: self.style.WARNING, ERR: self.style.ERROR}[level]
            self.stdout.write(style(line))
            if detail and level != OK:
                self.stdout.write(f"          {detail}")
        counts = {lvl: sum(1 for r in results if r[0] == lvl) for lvl in (OK, WARN, ERR)}
        self.stdout.write(f"\n{counts[OK]} OK, {counts[WARN]} aviso(s), {counts[ERR]} erro(s).")
        if counts[ERR]:
            raise CommandError("A configuração tem erros de segurança.")
