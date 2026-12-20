import time

from django.conf import settings
from django.contrib.auth.models import User
from django.test import TestCase, override_settings

from .models import AuditEvent
from .tests_modules import make_user

GOOD = "Zq!9-long-pass-77"


class SessionTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user("ana", password=GOOD)
        self.user.user_permissions.add(*__import__("django.contrib.auth.models", fromlist=["Permission"]).Permission.objects.filter(codename="access_certhub"))

    def login(self, client=None):
        (client or self.client).post("/login/", {"username": "ana", "password": GOOD})

    def test_settings_are_30_minutes_idle_and_12_hours_max(self):
        self.assertEqual(settings.SESSION_COOKIE_AGE, 30 * 60)
        self.assertEqual(settings.SESSION_MAX_HOURS, 12)
        self.assertTrue(settings.SESSION_SAVE_EVERY_REQUEST)  # a inatividade conta desde o último pedido
        self.assertTrue(settings.SESSION_COOKIE_HTTPONLY)
        self.assertEqual(settings.SESSION_COOKIE_SAMESITE, "Lax")

    def test_cookie_is_httponly_and_samesite(self):
        self.login()
        c = self.client.cookies[settings.SESSION_COOKIE_NAME]
        self.assertTrue(c["httponly"])
        self.assertEqual(c["samesite"], "Lax")
        self.assertEqual(int(c["max-age"]), 30 * 60)

    def test_login_stamps_the_session(self):
        before = time.time()
        self.login()
        self.assertGreaterEqual(self.client.session["login_at"], before - 1)

    def test_session_past_max_duration_is_ended_and_audited(self):
        self.login()
        s = self.client.session
        s["login_at"] = time.time() - 12 * 3600 - 60
        s.save()
        r = self.client.get("/certhub/history/")
        self.assertEqual(r.status_code, 302)
        self.assertIn("/login/?", r["Location"])
        self.assertIn("expired=1", r["Location"])
        self.assertIn("next=%2Fcerthub%2Fhistory%2F", r["Location"])
        self.assertNotIn("_auth_user_id", self.client.session)
        self.assertTrue(AuditEvent.objects.filter(action="session_expired", target="ana").exists())

    def test_session_just_under_the_limit_keeps_working(self):
        self.login()
        s = self.client.session
        s["login_at"] = time.time() - 12 * 3600 + 120
        s.save()
        self.assertEqual(self.client.get("/certhub/history/").status_code, 200)

    def test_activity_does_not_extend_the_max_duration(self):
        self.login()
        s = self.client.session
        stamp = time.time() - 3600
        s["login_at"] = stamp
        s.save()
        self.client.get("/certhub/history/")
        self.assertEqual(self.client.session["login_at"], stamp)

    def test_old_session_without_stamp_gets_one(self):
        self.client.force_login(self.user)
        s = self.client.session
        s.pop("login_at", None)
        s.save()
        self.assertEqual(self.client.get("/certhub/history/").status_code, 200)
        self.assertIn("login_at", self.client.session)

    def test_expired_banner_on_login_page(self):
        self.assertContains(self.client.get("/login/?expired=1"), "A sessão expirou")
        self.assertNotContains(self.client.get("/login/"), "A sessão expirou")

    @override_settings(SESSION_MAX_HOURS=1)
    def test_max_duration_is_configurable(self):
        self.login()
        s = self.client.session
        s["login_at"] = time.time() - 3700
        s.save()
        self.assertEqual(self.client.get("/certhub/history/").status_code, 302)

    def test_api_is_not_affected_by_session_rules(self):
        self.assertEqual(self.client.post("/api/sign/").status_code, 401)


class PasswordPolicyTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user("ana", password=GOOD, first_name="Ana", email="ana@bca.cv")
        self.client.force_login(self.user)

    def change(self, new):
        return self.client.post("/account/password/", {"old_password": GOOD, "new_password1": new, "new_password2": new})

    def test_min_length_is_12(self):
        r = self.change("Ab3$efgh!jk")  # 11
        self.assertEqual(r.status_code, 200)
        self.assertContains(r, "12 caracteres")
        self.assertEqual(self.change("Ab3$efgh!jkL").status_code, 302)  # 12

    def test_common_numeric_and_similar_are_rejected(self):
        for bad in ("qwerty123456", "123456789012"):
            self.assertEqual(self.change(bad).status_code, 200, bad)

    def test_password_similar_to_username_is_rejected(self):
        from django.contrib.auth.password_validation import validate_password
        from django.core.exceptions import ValidationError

        u = User(username="carlos.ferreira", email="carlos@bca.cv")
        with self.assertRaises(ValidationError):
            validate_password("carlos.ferreira1", u)

    def test_changing_password_keeps_this_session_and_ends_the_others(self):
        other = self.client_class()
        other.post("/login/", {"username": "ana", "password": GOOD})
        self.assertEqual(other.get("/account/").status_code, 200)
        self.assertEqual(self.change("Ab3$efgh!jkL").status_code, 302)
        self.assertEqual(self.client.get("/account/").status_code, 200)  # a sessão que mudou continua
        self.assertEqual(other.get("/account/").status_code, 302)  # a outra terminou

    def test_admin_reset_ends_user_sessions(self):
        admin = make_user("adm", "manage_users")
        ac = self.client_class()
        ac.force_login(admin)
        ac.post(f"/manage/users/{self.user.pk}/reset-password/")
        self.assertEqual(self.client.get("/account/").status_code, 302)

    def test_temporary_passwords_are_at_least_16_chars(self):
        from .manage import _temp_password

        self.assertGreaterEqual(len(_temp_password(self.user)), 16)
