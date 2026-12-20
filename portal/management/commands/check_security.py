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


def run_checks() -> list[tuple[str, str, str]]:
    """Devolve [(nível, título, detalhe)]. Só lê configuração; não altera nada."""
    from django.contrib.auth import get_user_model

    from portal import mfa
    from portal.models import UserProfile

    out = []

    def add(level, title, detail=""):
        out.append((level, title, detail))

    if settings.DEBUG:
        add(ERR, "Modo de depuração ligado", "Tirar DJANGO_DEBUG do .env: mostra erros detalhados a qualquer pessoa.")
    else:
        add(OK, "Modo de depuração desligado")

    key = settings.SECRET_KEY
    if key.startswith("django-insecure") or len(key) < 32:
        add(ERR, "Chave secreta fraca", "Gerar uma chave nova e longa para DJANGO_SECRET_KEY (nunca a de desenvolvimento).")
    elif len(key) < 50:
        add(WARN, "Chave secreta curta", "Recomenda-se 50 ou mais caracteres aleatórios.")
    else:
        add(OK, "Chave secreta com bom tamanho")

    hosts = settings.ALLOWED_HOSTS
    if "*" in hosts:
        add(ERR, "ALLOWED_HOSTS aceita qualquer nome", "Indicar só o nome do site em DJANGO_ALLOWED_HOSTS.")
    elif set(hosts) <= {"localhost", "127.0.0.1"}:
        add(WARN, "ALLOWED_HOSTS só tem localhost", "Em produção, indicar o nome do site em DJANGO_ALLOWED_HOSTS.")
    else:
        add(OK, "ALLOWED_HOSTS definido", ", ".join(hosts))

    # Esta consola não é o IIS: o HTTPS pode estar ligado só no web.config. Nesse caso calculam-se os valores efetivos.
    web_config = settings.BASE_DIR / "web.config"
    wc_text = web_config.read_text(errors="ignore") if web_config.exists() else ""
    # No IIS as variáveis do web.config já estão no processo e o .env não as substitui (load_dotenv sem override).
    eff = {**os.environ, **_web_config_env(wc_text)}
    cookies_secure = settings.SESSION_COOKIE_SECURE and settings.CSRF_COOKIE_SECURE
    ssl_redirect = getattr(settings, "SECURE_SSL_REDIRECT", False)
    hsts = getattr(settings, "SECURE_HSTS_SECONDS", 0)
    from_web_config = False
    if not cookies_secure and eff.get("DJANGO_BEHIND_HTTPS") == "1":
        cookies_secure, from_web_config = True, True
        ssl_redirect = eff.get("DJANGO_SSL_REDIRECT", "1") == "1"
        hsts = int(eff.get("DJANGO_HSTS_SECONDS", "3600") or 0)
    if not cookies_secure:
        add(ERR, "Cookies sem a marca Secure", "Atrás de HTTPS, definir DJANGO_BEHIND_HTTPS=1 (no .env ou no web.config).")
    else:
        add(OK, "Cookies de sessão e CSRF só por HTTPS", "(valor lido do web.config)" if from_web_config else "")
    if not ssl_redirect:
        add(WARN, "Sem redirecionamento http para https na aplicação",
            "Normal se o IIS já o faz (DJANGO_SSL_REDIRECT=0). Confirme que não há binding http aberto.")
    if hsts >= ONE_YEAR:
        add(OK, "HSTS de pelo menos 1 ano")
    elif hsts > 0:
        add(WARN, f"HSTS curto ({hsts} s)", "Com tudo estável, subir DJANGO_HSTS_SECONDS (ex.: 31536000 = 1 ano).")
    else:
        add(WARN, "HSTS desligado", "Definir DJANGO_HSTS_SECONDS quando o site estiver só em HTTPS.")

    if "sqlite" in settings.DATABASES["default"]["ENGINE"]:
        add(WARN, "Base de dados SQLite", "Em produção usar PostgreSQL (DB_ENGINE=postgresql).")
    else:
        add(OK, "Base de dados PostgreSQL")

    if settings.DJANGO_ADMIN_ENABLED:
        add(WARN, "Django admin ligado", "Só para emergências: apagar INFRAHUB_ENABLE_DJANGO_ADMIN e reiniciar o pool.")
    else:
        add(OK, "Django admin desligado")

    if os.environ.get("INFRAHUB_FILE_KEY", "").strip():
        add(OK, "INFRAHUB_FILE_KEY definida")
    else:
        add(WARN, "INFRAHUB_FILE_KEY não definida",
            "Os segredos do MFA usam uma chave derivada da chave secreta; defina uma chave própria (ver docs/seguranca.md).")

    if wc_text:
        text = wc_text
        if "--trusted-proxy" in text:
            add(OK, "web.config com IP real do cliente (--trusted-proxy)")
        else:
            add(WARN, "web.config sem --trusted-proxy", "A auditoria regista 127.0.0.1 em vez do IP real (docs/seguranca.md, ponto 1).")
        if "--url-scheme=https" not in text:
            add(WARN, "web.config sem --url-scheme=https", "Atrás de HTTPS, o waitress deve receber --url-scheme=https.")

    validators = [v for v in settings.AUTH_PASSWORD_VALIDATORS if v["NAME"].endswith("MinimumLengthValidator")]
    if validators and validators[0].get("OPTIONS", {}).get("min_length", 8) >= 12:
        add(OK, "Palavras-passe com 12 ou mais caracteres")
    else:
        add(ERR, "Palavra-passe mínima abaixo de 12 caracteres")

    if settings.SESSION_COOKIE_AGE > 3600 or settings.SESSION_MAX_HOURS > 12:
        add(WARN, "Sessão longa", f"{settings.SESSION_IDLE_MINUTES} min de inatividade, {settings.SESSION_MAX_HOURS} h no máximo.")
    else:
        add(OK, f"Sessão: {settings.SESSION_IDLE_MINUTES} min de inatividade, {settings.SESSION_MAX_HOURS} h no máximo")

    users = get_user_model().objects.filter(is_active=True)
    if mfa.is_required():
        add(OK, "MFA obrigatório para todos")
    else:
        add(WARN, "MFA opcional", "Em Administração → Segurança pode torná-lo obrigatório.")
    with_mfa = set(UserProfile.objects.filter(mfa_enabled=True).values_list("user_id", flat=True))
    supers = [u.username for u in users.filter(is_superuser=True) if u.pk not in with_mfa]
    if supers:
        add(WARN, "Superadministradores sem MFA", ", ".join(supers))
    n_without = users.exclude(pk__in=with_mfa).count()
    if n_without:
        add(WARN if not mfa.is_required() else OK, f"{n_without} utilizador(es) ativo(s) sem MFA")
    return out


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
