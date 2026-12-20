import datetime
import os
from io import StringIO
from unittest import mock

from django.core.files.uploadedfile import SimpleUploadedFile
from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import TestCase, override_settings
from django.utils import timezone

from signing.models import SigningCertificate, SigningToken, SiteSettings

from . import ratelimit
from .management.commands.check_security import ERR, OK, WARN, run_checks
from .models import AuditEvent, RateEvent
from .tests_modules import make_user


class ApiRateLimitTests(TestCase):
    def setUp(self):
        s = SiteSettings.load()
        s.verify_after_sign = False
        s.save()
        self.cert = SigningCertificate.objects.create(
            name="c", thumbprint="AB" * 20, subject="CN=x", not_before=timezone.now(),
            not_after=timezone.now() + datetime.timedelta(days=30))
        self.user = make_user("dev", "can_sign", "access_certhub")
        t = SigningToken(user=self.user, name="ci")
        self.raw = t.set_new_token()
        t.save()

    def sign(self, token=None, ip="10.1.1.1"):
        ok = mock.Mock(returncode=0, stdout="", stderr="")
        with mock.patch("signing.signer.subprocess.run", return_value=ok):
            return self.client.post("/api/sign/", {"file": SimpleUploadedFile("a.dll", b"MZ")},
                                    HTTP_AUTHORIZATION=f"Bearer {token or self.raw}", REMOTE_ADDR=ip)

    def test_invalid_tokens_block_the_ip_after_the_limit(self):
        for _ in range(ratelimit.FAIL_MAX):
            self.assertEqual(self.sign("lixo").status_code, 401)
        r = self.sign("lixo")
        self.assertEqual(r.status_code, 429)
        self.assertEqual(r["Retry-After"], "900")
        self.assertEqual(AuditEvent.objects.filter(action="api_ip_blocked", target="10.1.1.1").count(), 1)

    def test_blocked_ip_cannot_use_a_valid_token_either_but_other_ips_can(self):
        for _ in range(ratelimit.FAIL_MAX):
            self.sign("lixo")
        self.assertEqual(self.sign().status_code, 429)
        self.assertEqual(self.sign(ip="10.2.2.2").status_code, 200)

    def test_blocked_requests_do_not_grow_the_table(self):
        for _ in range(ratelimit.FAIL_MAX):
            self.sign("lixo")
        n = RateEvent.objects.count()
        for _ in range(5):
            self.sign("lixo")
        self.assertEqual(RateEvent.objects.count(), n)

    def test_failure_block_expires(self):
        for _ in range(ratelimit.FAIL_MAX):
            self.sign("lixo")
        RateEvent.objects.update(created_at=timezone.now() - datetime.timedelta(minutes=16))
        self.assertEqual(self.sign().status_code, 200)

    @mock.patch.object(ratelimit, "REQ_MAX", 3)
    def test_per_user_rate_limit(self):
        for _ in range(3):
            self.assertEqual(self.sign().status_code, 200)
        r = self.sign()
        self.assertEqual((r.status_code, r["Retry-After"]), (429, "60"))
        self.assertIn("Limite", r.json()["error"])
        for _ in range(3):
            self.assertEqual(self.sign().status_code, 429)
        self.assertEqual(AuditEvent.objects.filter(action="api_rate_limited", username="dev").count(), 1)

    @mock.patch.object(ratelimit, "REQ_MAX", 3)
    def test_limit_is_per_user_and_resets_after_a_minute(self):
        for _ in range(3):
            self.sign()
        other = make_user("dev2", "can_sign", "access_certhub")
        t = SigningToken(user=other, name="ci2")
        raw2 = t.set_new_token()
        t.save()
        self.assertEqual(self.sign(raw2).status_code, 200)
        RateEvent.objects.update(created_at=timezone.now() - datetime.timedelta(minutes=2))
        self.assertEqual(self.sign().status_code, 200)

    def test_default_limit_allows_normal_pipelines(self):
        self.assertGreaterEqual(ratelimit.REQ_MAX, 60)

    def test_old_events_are_purged(self):
        RateEvent.objects.create(key="apifail:9.9.9.9")
        RateEvent.objects.update(created_at=timezone.now() - datetime.timedelta(hours=2))
        self.sign("lixo")
        self.assertFalse(RateEvent.objects.filter(key="apifail:9.9.9.9").exists())

    def test_web_signing_is_not_limited(self):
        self.client.force_login(self.user)
        with mock.patch.object(ratelimit, "REQ_MAX", 0):
            r = self.client.get("/certhub/sign/")
        self.assertEqual(r.status_code, 200)


class CheckSecurityTests(TestCase):
    def levels(self, **env):
        with mock.patch.dict(os.environ, env):
            return {title: level for level, title, _ in run_checks()}

    def test_good_production_settings_have_no_errors(self):
        good = dict(DEBUG=False, SECRET_KEY="k" * 60, ALLOWED_HOSTS=["infrahub.bca.cv"],
                    SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True, SECURE_SSL_REDIRECT=True,
                    SECURE_HSTS_SECONDS=31536000)
        with override_settings(**good):
            res = {t: lvl for lvl, t, _ in run_checks()}
        self.assertNotIn(ERR, res.values())
        self.assertEqual(res["Modo de depuração desligado"], OK)
        self.assertEqual(res["HSTS de pelo menos 1 ano"], OK)

    def test_debug_weak_key_and_wildcard_hosts_are_errors(self):
        with override_settings(DEBUG=True, SECRET_KEY="django-insecure-abc", ALLOWED_HOSTS=["*"]):
            res = {t: lvl for lvl, t, _ in run_checks()}
        self.assertEqual(res["Modo de depuração ligado"], ERR)
        self.assertEqual(res["Chave secreta fraca"], ERR)
        self.assertEqual(res["ALLOWED_HOSTS aceita qualquer nome"], ERR)

    def test_insecure_cookies_are_an_error(self):
        with override_settings(SESSION_COOKIE_SECURE=False):
            self.assertEqual({t: l for l, t, _ in run_checks()}["Cookies sem a marca Secure"], ERR)

    def test_short_hsts_and_enabled_admin_are_warnings(self):
        with override_settings(SECURE_HSTS_SECONDS=3600, DJANGO_ADMIN_ENABLED=True):
            res = {t: l for l, t, _ in run_checks()}
        self.assertEqual(res["HSTS curto (3600 s)"], WARN)
        self.assertEqual(res["Django admin ligado"], WARN)

    def test_file_key_and_mfa_warnings(self):
        self.assertEqual(self.levels(INFRAHUB_FILE_KEY="")["INFRAHUB_FILE_KEY não definida"], WARN)
        self.assertEqual(self.levels(INFRAHUB_FILE_KEY="x")["INFRAHUB_FILE_KEY definida"], OK)
        self.assertEqual(self.levels()["MFA opcional"], WARN)

    def test_superusers_without_mfa_are_listed(self):
        from django.contrib.auth.models import User

        User.objects.create_superuser("root", password="x")
        res = {t: d for _, t, d in run_checks()}
        self.assertEqual(res["Superadministradores sem MFA"], "root")

    def test_command_fails_on_errors_and_prints_levels(self):
        out = StringIO()
        with override_settings(DEBUG=True):
            with self.assertRaises(CommandError):
                call_command("check_security", stdout=out)
        self.assertIn("[ERRO ] Modo de depuração ligado", out.getvalue())

    def test_command_passes_without_errors(self):
        out = StringIO()
        with override_settings(DEBUG=False, SECRET_KEY="k" * 60, SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True):
            call_command("check_security", stdout=out)
        self.assertIn("0 erro(s)", out.getvalue())

    def test_https_set_only_in_web_config_is_not_an_error(self):
        import tempfile
        from pathlib import Path

        wc = ('<httpPlatform arguments="--trusted-proxy=127.0.0.1 --url-scheme=https x:y"><environmentVariables>'
              '<environmentVariable name="DJANGO_BEHIND_HTTPS" value="1" />'
              '<environmentVariable name="DJANGO_SSL_REDIRECT" value="0" />'
              '<environmentVariable name="DJANGO_HSTS_SECONDS" value="31536000" />'
              '</environmentVariables></httpPlatform>')
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "web.config").write_text(wc)
            with override_settings(BASE_DIR=Path(d), SESSION_COOKIE_SECURE=False, CSRF_COOKIE_SECURE=False,
                                   SECURE_SSL_REDIRECT=False, SECURE_HSTS_SECONDS=0):
                res = {t: l for l, t, _ in run_checks()}
        self.assertEqual(res["Cookies de sessão e CSRF só por HTTPS"], OK)
        self.assertEqual(res["HSTS de pelo menos 1 ano"], OK)
        self.assertEqual(res["Sem redirecionamento http para https na aplicação"], WARN)  # DJANGO_SSL_REDIRECT=0
        self.assertNotIn("Cookies sem a marca Secure", res)

    def test_web_config_wins_over_dotenv_value_in_shell(self):
        import os
        import tempfile
        from pathlib import Path
        from unittest import mock

        wc = '<environmentVariable name="DJANGO_BEHIND_HTTPS" value="1" />'
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "web.config").write_text(wc)
            with mock.patch.dict(os.environ, {"DJANGO_BEHIND_HTTPS": "0"}), override_settings(
                BASE_DIR=Path(d), SESSION_COOKIE_SECURE=False, CSRF_COOKIE_SECURE=False
            ):
                res = {t: l for l, t, _ in run_checks()}
        self.assertEqual(res["Cookies de sessão e CSRF só por HTTPS"], OK)

    def test_web_config_without_https_flag_still_errors(self):
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "web.config").write_text("<httpPlatform arguments='x' />")
            with override_settings(BASE_DIR=Path(d), SESSION_COOKIE_SECURE=False):
                res = {t: l for l, t, _ in run_checks()}
        self.assertEqual(res["Cookies sem a marca Secure"], ERR)

    def test_web_config_without_trusted_proxy_warns(self):
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "web.config").write_text('<httpPlatform arguments="--listen=127.0.0.1:1 x:y" />')
            with override_settings(BASE_DIR=Path(d)):
                res = {t: l for l, t, _ in run_checks()}
        self.assertEqual(res["web.config sem --trusted-proxy"], WARN)
        self.assertEqual(res["web.config sem --url-scheme=https"], WARN)
