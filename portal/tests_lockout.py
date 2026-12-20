import datetime
from io import StringIO

from django.contrib.auth.models import User
from django.core.management import call_command
from django.test import TestCase
from django.utils import timezone

from . import lockout
from .models import AuditEvent, LoginFailure, UserProfile
from .tests_modules import make_user

GOOD = "Zq!9-long-pass-77"


class AccountLockoutTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user("ana", password=GOOD)

    def login(self, password, name="ana", ip="10.0.0.1"):
        return self.client.post("/login/", {"username": name, "password": password}, REMOTE_ADDR=ip)

    def profile(self):
        return UserProfile.objects.get(user=self.user)

    def test_three_failures_lock_the_account_even_for_the_right_password(self):
        for _ in range(3):
            self.login("errada")
        self.assertTrue(lockout.is_locked(self.user))
        self.assertTrue(AuditEvent.objects.filter(action="account_locked", target="ana").exists())
        r = self.login(GOOD)
        self.assertNotIn("_auth_user_id", self.client.session)
        self.assertContains(r, "conta bloqueada")

    def test_two_failures_do_not_lock_and_success_resets_the_count(self):
        self.login("a")
        self.login("b")
        self.assertEqual(self.profile().failed_logins, 2)
        self.login(GOOD)
        self.assertEqual(self.profile().failed_logins, 0)
        self.client.logout()
        self.login("a")
        self.login("b")
        self.assertFalse(lockout.is_locked(self.user))

    def test_same_message_for_wrong_password_unknown_user_and_locked(self):
        a = self.login("errada")
        b = self.login("x", name="nao_existe")
        for _ in range(3):
            self.login("errada")
        c = self.login(GOOD)
        msgs = {r.content.decode().count("Utilizador ou palavra-passe incorretos, ou conta bloqueada") for r in (a, b, c)}
        self.assertEqual(msgs, {1})

    def test_unknown_user_is_not_stored_as_account(self):
        for _ in range(5):
            self.login("x", name="fantasma")
        self.assertFalse(User.objects.filter(username="fantasma").exists())
        self.assertEqual(UserProfile.objects.count(), 0 + UserProfile.objects.filter(user=self.user).count())

    def test_inactive_user_is_not_locked_or_counted(self):
        self.user.is_active = False
        self.user.save()
        for _ in range(4):
            self.login("x")
        self.assertFalse(UserProfile.objects.filter(user=self.user, locked_at__isnull=False).exists())

    def test_existing_session_is_not_killed_by_a_lock(self):
        self.client.force_login(self.user)
        for _ in range(3):
            self.login("x", ip="10.0.0.9")  # outro cliente anónimo
        other = self.client_class()
        for _ in range(3):
            other.post("/login/", {"username": "ana", "password": "x"})
        self.assertTrue(lockout.is_locked(self.user))
        self.assertEqual(self.client.get("/account/").status_code, 200)

    def test_locked_failures_are_not_counted_again(self):
        for _ in range(6):
            self.login("x")
        self.assertEqual(self.profile().failed_logins, 3)
        self.assertEqual(AuditEvent.objects.filter(action="account_locked").count(), 1)
        self.assertEqual(AuditEvent.objects.filter(action="login_failed", detail="conta bloqueada").count(), 3)

    def test_admin_can_unlock_and_it_is_audited(self):
        for _ in range(3):
            self.login("x")
        admin = make_user("adm", "manage_users")
        self.client.force_login(admin)
        self.assertContains(self.client.get("/manage/users/"), "Bloqueada")
        self.assertContains(self.client.get(f"/manage/users/{self.user.pk}/"), "Desbloquear conta")
        self.client.post(f"/manage/users/{self.user.pk}/unlock/")
        self.assertFalse(lockout.is_locked(self.user))
        self.assertTrue(AuditEvent.objects.filter(action="account_unlocked", username="adm").exists())
        self.client.logout()
        self.login(GOOD)
        self.assertIn("_auth_user_id", self.client.session)

    def test_unlock_needs_permission(self):
        for _ in range(3):
            self.login("x")
        self.client.force_login(make_user("x1", "access_certhub"))
        self.assertEqual(self.client.post(f"/manage/users/{self.user.pk}/unlock/").status_code, 403)
        self.assertTrue(lockout.is_locked(self.user))

    def test_only_superuser_unlocks_superuser(self):
        root = User.objects.create_superuser("root", password=GOOD)
        for _ in range(3):
            self.login("x", name="root")
        self.client.force_login(make_user("adm", "manage_users"))
        self.client.post(f"/manage/users/{root.pk}/unlock/")
        self.assertTrue(lockout.is_locked(root))

    def test_password_reset_unlocks(self):
        for _ in range(3):
            self.login("x")
        self.client.force_login(make_user("adm", "manage_users"))
        self.client.post(f"/manage/users/{self.user.pk}/reset-password/")
        self.assertFalse(lockout.is_locked(self.user))

    def test_emergency_command(self):
        for _ in range(3):
            self.login("x")
        out = StringIO()
        call_command("unlock_user", "ana", stdout=out)
        self.assertFalse(lockout.is_locked(self.user))
        self.assertIn("desbloqueada", out.getvalue())
        call_command("unlock_user", "ana", stdout=out)
        self.assertIn("não estava bloqueada", out.getvalue())


class IpThrottleTests(TestCase):
    def fail(self, ip, n=1, name="x"):
        for _ in range(n):
            self.client.post("/login/", {"username": name, "password": "x"}, REMOTE_ADDR=ip)

    def test_ip_is_blocked_after_20_failures(self):
        self.fail("10.5.5.5", 20)
        self.assertTrue(AuditEvent.objects.filter(action="login_ip_blocked", target="10.5.5.5").exists())
        r = self.client.post("/login/", {"username": "x", "password": "x"}, REMOTE_ADDR="10.5.5.5")
        self.assertEqual(r.status_code, 429)
        self.assertContains(r, "Demasiadas tentativas", status_code=429)
        self.assertEqual(LoginFailure.objects.filter(ip_address="10.5.5.5").count(), 20)  # bloqueado não acumula

    def test_other_ip_is_not_affected_and_blocked_ip_cannot_log_in_either(self):
        User.objects.create_user("ana", password=GOOD)
        self.fail("10.5.5.5", 20)
        r = self.client.post("/login/", {"username": "ana", "password": GOOD}, REMOTE_ADDR="10.5.5.5")
        self.assertEqual(r.status_code, 429)
        self.assertNotIn("_auth_user_id", self.client.session)
        r = self.client.post("/login/", {"username": "ana", "password": GOOD}, REMOTE_ADDR="10.6.6.6")
        self.assertEqual(r.status_code, 302)

    def test_block_expires_after_the_window(self):
        self.fail("10.5.5.5", 20)
        LoginFailure.objects.update(created_at=timezone.now() - datetime.timedelta(minutes=16))
        r = self.client.post("/login/", {"username": "x", "password": "x"}, REMOTE_ADDR="10.5.5.5")
        self.assertEqual(r.status_code, 200)

    def test_old_failures_are_purged(self):
        LoginFailure.objects.create(ip_address="10.1.1.1")
        LoginFailure.objects.update(created_at=timezone.now() - datetime.timedelta(days=2))
        self.fail("10.2.2.2")
        self.assertFalse(LoginFailure.objects.filter(ip_address="10.1.1.1").exists())

    def test_ip_block_logged_once(self):
        self.fail("10.5.5.5", 25)
        self.assertEqual(AuditEvent.objects.filter(action="login_ip_blocked").count(), 1)
