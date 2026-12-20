import time
from io import StringIO

import pyotp
from django.contrib.auth.models import User
from django.core.management import call_command
from django.test import TestCase

from . import lockout, mfa
from .models import AuditEvent, RecoveryCode, SecuritySettings, UserProfile
from .tests_modules import make_user

GOOD = "Zq!9-long-pass-77"


def code_for(secret, offset=0):
    return pyotp.TOTP(secret).at(int(time.time()) + offset * 30)


class MfaBase(TestCase):
    def setUp(self):
        self.user = User.objects.create_user("ana", password=GOOD)
        self.user.user_permissions.add(*make_user("tmp", "access_certhub").user_permissions.all())

    def enroll(self, user=None):
        """Ativa o MFA diretamente; devolve (segredo, códigos de recuperação)."""
        user = user or self.user
        secret = mfa.new_secret()
        codes = mfa.enable(user, secret, step=0)
        return secret, codes

    def login_password(self, name="ana", password=GOOD, ip="10.0.0.1", client=None):
        return (client or self.client).post("/login/", {"username": name, "password": password}, REMOTE_ADDR=ip)


class TotpCoreTests(TestCase):
    def test_rfc6238_vector(self):
        # RFC 6238, SHA-1, segredo "12345678901234567890", t=59 -> 94287082 (os últimos 6 dígitos: 287082)
        secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        self.assertEqual(mfa.match_step(secret, "287082", now=59), 1)

    def test_window_is_plus_minus_one_step_and_no_replay(self):
        secret = mfa.new_secret()
        now = 1_700_000_000
        t = pyotp.TOTP(secret)
        self.assertEqual(mfa.match_step(secret, t.at(now - 30), now=now), now // 30 - 1)
        self.assertEqual(mfa.match_step(secret, t.at(now + 30), now=now), now // 30 + 1)
        self.assertIsNone(mfa.match_step(secret, t.at(now - 90), now=now))
        step = mfa.match_step(secret, t.at(now), now=now)
        self.assertIsNone(mfa.match_step(secret, t.at(now), last_step=step, now=now))  # já usado

    def test_garbage_codes_are_rejected(self):
        for bad in ("", "12345", "1234567", "abcdef", "12 34 5x", None):
            self.assertIsNone(mfa.match_step(mfa.new_secret(), bad))

    def test_secret_is_stored_encrypted_and_round_trips(self):
        user = User.objects.create_user("z", password=GOOD)
        secret = mfa.new_secret()
        mfa.enable(user, secret, 0)
        stored = UserProfile.objects.get(user=user).mfa_secret
        self.assertNotIn(secret, stored)
        self.assertEqual(mfa.decrypt_secret(stored), secret)

    def test_secret_survives_adding_a_file_key_later(self):
        import os
        from cryptography.fernet import Fernet

        token = mfa.encrypt_secret("ABC")
        os.environ["INFRAHUB_FILE_KEY"] = Fernet.generate_key().decode()
        try:
            self.assertEqual(mfa.decrypt_secret(token), "ABC")
            self.assertEqual(mfa.decrypt_secret(mfa.encrypt_secret("XYZ")), "XYZ")
        finally:
            del os.environ["INFRAHUB_FILE_KEY"]

    def test_recovery_codes_are_hashed_single_use_and_replaced(self):
        user = User.objects.create_user("z", password=GOOD)
        codes = mfa.new_recovery_codes(user)
        self.assertEqual(len(codes), 8)
        self.assertFalse(RecoveryCode.objects.filter(code_hash=codes[0]).exists())
        self.assertTrue(mfa.use_recovery_code(user, codes[0].upper()))  # ignora maiúsculas
        self.assertFalse(mfa.use_recovery_code(user, codes[0]))
        self.assertEqual(mfa.remaining_codes(user), 7)
        mfa.new_recovery_codes(user)
        self.assertFalse(mfa.use_recovery_code(user, codes[1]))


class LoginWithMfaTests(MfaBase):
    def test_password_alone_does_not_log_in(self):
        self.enroll()
        r = self.login_password()
        self.assertRedirects(r, "/login/mfa/", fetch_redirect_response=False)
        self.assertNotIn("_auth_user_id", self.client.session)
        self.assertEqual(self.client.get("/account/").status_code, 302)
        self.assertFalse(AuditEvent.objects.filter(action="login_success").exists())

    def test_correct_code_completes_login_and_goes_to_next(self):
        secret, _ = self.enroll()
        self.client.post("/login/?next=/account/", {"username": "ana", "password": GOOD})
        r = self.client.post("/login/mfa/", {"code": code_for(secret)})
        self.assertRedirects(r, "/account/", fetch_redirect_response=False)
        self.assertIn("_auth_user_id", self.client.session)
        self.assertTrue(AuditEvent.objects.filter(action="login_success", username="ana").exists())
        self.assertIn("login_at", self.client.session)

    def test_wrong_code_fails_audited_and_counts_towards_lockout(self):
        self.enroll()
        self.login_password()
        for _ in range(2):
            r = self.client.post("/login/mfa/", {"code": "000000"})
            self.assertContains(r, "Código inválido")
        self.assertEqual(AuditEvent.objects.filter(action="mfa_failed").count(), 2)
        r = self.client.post("/login/mfa/", {"code": "000000"})
        self.assertRedirects(r, "/login/", fetch_redirect_response=False)  # 3.ª falha: conta bloqueada
        self.assertTrue(lockout.is_locked(self.user))

    def test_code_cannot_be_used_twice(self):
        secret, _ = self.enroll()
        code = code_for(secret)
        self.login_password()
        self.client.post("/login/mfa/", {"code": code})
        self.client.logout()
        self.login_password()
        r = self.client.post("/login/mfa/", {"code": code})
        self.assertContains(r, "Código inválido")

    def test_recovery_code_logs_in_once_and_is_audited(self):
        _, codes = self.enroll()
        self.login_password()
        r = self.client.post("/login/mfa/", {"code": codes[0]})
        self.assertRedirects(r, "/", fetch_redirect_response=False)
        self.assertIn("_auth_user_id", self.client.session)
        self.assertTrue(AuditEvent.objects.filter(action="mfa_recovery_used", username="ana").exists())
        self.client.logout()
        self.login_password()
        self.assertContains(self.client.post("/login/mfa/", {"code": codes[0]}), "Código inválido")

    def test_mfa_page_without_pending_login_goes_to_login(self):
        self.assertRedirects(self.client.get("/login/mfa/"), "/login/", fetch_redirect_response=False)

    def test_pending_login_expires(self):
        secret, _ = self.enroll()
        self.login_password()
        s = self.client.session
        s["mfa_pending"]["ts"] = time.time() - 400
        s.save()
        self.assertRedirects(self.client.post("/login/mfa/", {"code": code_for(secret)}), "/login/",
                             fetch_redirect_response=False)
        self.assertNotIn("_auth_user_id", self.client.session)

    def test_wrong_password_never_reaches_the_mfa_step(self):
        self.enroll()
        r = self.login_password(password="errada")
        self.assertEqual(r.status_code, 200)
        self.assertNotIn("mfa_pending", self.client.session)

    def test_user_without_mfa_logs_in_directly(self):
        self.assertRedirects(self.login_password(), "/", fetch_redirect_response=False)

    def test_open_redirect_is_not_followed(self):
        secret, _ = self.enroll()
        self.client.post("/login/?next=https://evil.example/", {"username": "ana", "password": GOOD})
        r = self.client.post("/login/mfa/", {"code": code_for(secret)})
        self.assertEqual(r["Location"], "/")

    def test_ip_throttle_applies_to_mfa_step(self):
        self.enroll()
        self.login_password(ip="10.8.8.8")
        from .models import LoginFailure

        LoginFailure.objects.bulk_create([LoginFailure(ip_address="10.8.8.8") for _ in range(20)])
        r = self.client.post("/login/mfa/", {"code": "000000"}, REMOTE_ADDR="10.8.8.8")
        self.assertEqual(r.status_code, 429)

    def test_django_admin_login_form_is_bypass_proof(self):
        r = self.client.get("/admin/login/?next=/admin/")
        self.assertRedirects(r, "/login/?next=%2Fadmin%2F", fetch_redirect_response=False)
        r = self.client.post("/admin/login/", {"username": "ana", "password": GOOD})
        self.assertEqual(r.status_code, 302)
        self.assertNotIn("_auth_user_id", self.client.session)


class SetupTests(MfaBase):
    def setUp(self):
        super().setUp()
        self.client.force_login(self.user)

    def start(self):
        r = self.client.get("/account/mfa/")
        self.assertContains(r, "data:image/svg+xml")
        return self.client.session["mfa_setup_secret"]

    def test_enable_flow_shows_recovery_codes_once(self):
        secret = self.start()
        r = self.client.post("/account/mfa/", {"action": "enable", "code": code_for(secret)})
        self.assertEqual(len(r.context["codes"]), 8)
        self.assertTrue(UserProfile.objects.get(user=self.user).mfa_enabled)
        self.assertTrue(AuditEvent.objects.filter(action="mfa_enabled", username="ana").exists())
        again = self.client.get("/account/mfa/")
        self.assertNotIn("codes", again.context)
        self.assertEqual(again.context["remaining"], 8)

    def test_wrong_code_does_not_enable(self):
        self.start()
        r = self.client.post("/account/mfa/", {"action": "enable", "code": "000000"})
        self.assertContains(r, "Código inválido")
        self.assertFalse(UserProfile.objects.get(user=self.user).mfa_enabled)

    def test_secret_not_in_page_after_enabled(self):
        secret = self.start()
        self.client.post("/account/mfa/", {"action": "enable", "code": code_for(secret)})
        self.assertNotContains(self.client.get("/account/mfa/"), secret)

    def test_regenerate_needs_password(self):
        secret, codes = self.enroll()
        r = self.client.post("/account/mfa/", {"action": "regenerate", "password": "errada"})
        self.assertContains(r, "Palavra-passe incorreta")
        self.assertEqual(mfa.remaining_codes(self.user), 8)
        r = self.client.post("/account/mfa/", {"action": "regenerate", "password": GOOD})
        self.assertEqual(len(r.context["codes"]), 8)
        self.assertFalse(mfa.use_recovery_code(self.user, codes[0]))

    def test_disable_needs_password_and_code(self):
        secret, _ = self.enroll()
        self.client.post("/account/mfa/", {"action": "disable", "password": GOOD, "code": "000000"})
        self.assertTrue(mfa.has_mfa(self.user))
        self.client.post("/account/mfa/", {"action": "disable", "password": "errada", "code": code_for(secret)})
        self.assertTrue(mfa.has_mfa(self.user))
        self.client.post("/account/mfa/", {"action": "disable", "password": GOOD, "code": code_for(secret)})
        self.assertFalse(mfa.has_mfa(self.user))
        self.assertEqual(RecoveryCode.objects.filter(user=self.user).count(), 0)

    def test_cannot_disable_when_required(self):
        secret, _ = self.enroll()
        SecuritySettings.objects.update_or_create(pk=1, defaults={"mfa_required": True})
        r = self.client.post("/account/mfa/", {"action": "disable", "password": GOOD, "code": code_for(secret)})
        self.assertContains(r, "obrigatório")
        self.assertTrue(mfa.has_mfa(self.user))

    def test_setup_requires_login(self):
        self.client.logout()
        self.assertEqual(self.client.get("/account/mfa/").status_code, 302)


class RequiredAndAdminTests(MfaBase):
    def setUp(self):
        super().setUp()
        self.admin = make_user("adm", "manage_users", "access_certhub")
        SecuritySettings.objects.update_or_create(pk=1, defaults={"mfa_required": True})

    def test_user_without_mfa_is_sent_to_setup_and_nothing_else(self):
        self.client.force_login(self.user)
        for url in ("/", "/certhub/history/", "/account/", "/manage/users/"):
            self.assertRedirects(self.client.get(url), "/account/mfa/", fetch_redirect_response=False, msg_prefix=url)
        self.assertEqual(self.client.get("/account/mfa/").status_code, 200)
        self.assertEqual(self.client.post("/logout/").status_code, 302)

    def test_user_with_mfa_is_not_redirected(self):
        self.enroll()
        self.client.force_login(self.user)
        self.assertEqual(self.client.get("/certhub/history/").status_code, 200)

    def test_forced_password_change_comes_first(self):
        p = UserProfile.for_user(self.user)
        p.must_change_password = True
        p.save()
        self.client.force_login(self.user)
        self.assertRedirects(self.client.get("/"), "/account/password/", fetch_redirect_response=False)
        self.assertEqual(self.client.get("/account/password/").status_code, 200)

    def test_api_is_not_affected(self):
        self.assertEqual(self.client.post("/api/sign/").status_code, 401)

    def test_admin_toggles_requirement_and_it_is_audited(self):
        SecuritySettings.objects.update_or_create(pk=1, defaults={"mfa_required": False})
        self.enroll(self.admin)
        self.client.force_login(self.admin)
        self.client.post("/manage/security/mfa-required/", {"required": "1"})
        self.assertTrue(SecuritySettings.load().mfa_required)
        self.assertTrue(AuditEvent.objects.filter(action="mfa_requirement_changed", detail="ligado").exists())
        self.client.post("/manage/security/mfa-required/", {"required": "0"})
        self.assertFalse(SecuritySettings.load().mfa_required)

    def test_security_page_lists_users_without_mfa(self):
        self.enroll()
        self.enroll(self.admin)
        make_user("bob")
        self.client.force_login(self.admin)
        r = self.client.get("/manage/security/")
        names = [u.username for u in r.context["page"]]
        self.assertIn("bob", names)
        self.assertNotIn("ana", names)
        self.assertEqual(r.context["n_mfa"], 2)

    def test_security_pages_need_permission(self):
        self.enroll()
        u = make_user("plain", "access_certhub")
        self.enroll(u)
        self.client.force_login(u)
        self.assertEqual(self.client.get("/manage/security/").status_code, 403)
        self.assertEqual(self.client.post("/manage/security/mfa-required/", {"required": "1"}).status_code, 403)
        self.assertEqual(self.client.post(f"/manage/users/{self.user.pk}/mfa-reset/").status_code, 403)

    def test_admin_can_reset_user_mfa(self):
        self.enroll()
        self.enroll(self.admin)
        self.client.force_login(self.admin)
        self.assertContains(self.client.get("/manage/users/"), "MFA")
        self.assertContains(self.client.get(f"/manage/users/{self.user.pk}/"), "Remover MFA")
        self.client.post(f"/manage/users/{self.user.pk}/mfa-reset/")
        self.assertFalse(mfa.has_mfa(self.user))
        self.assertTrue(AuditEvent.objects.filter(action="mfa_reset", target="ana").exists())

    def test_only_superuser_resets_superuser(self):
        root = User.objects.create_superuser("root", password=GOOD)
        self.enroll(root)
        self.enroll(self.admin)
        self.client.force_login(self.admin)
        self.client.post(f"/manage/users/{root.pk}/mfa-reset/")
        self.assertTrue(mfa.has_mfa(root))

    def test_emergency_command(self):
        self.enroll()
        out = StringIO()
        call_command("reset_mfa", "ana", stdout=out)
        self.assertFalse(mfa.has_mfa(self.user))
        call_command("reset_mfa", "ana", stdout=out)
        self.assertIn("não tinha MFA", out.getvalue())
