import importlib
from contextlib import contextmanager

import config.urls
from django.contrib.auth.models import User
from django.test import TestCase, override_settings
from django.urls import clear_url_caches

from . import mfa
from .models import AuditEvent
from .tests_modules import make_user

GOOD = "Zq!9-long-pass-77"


@contextmanager
def django_admin(enabled=True):
    """Liga ou desliga o Django admin: as rotas decidem-se ao carregar o urls.py, por isso recarrega-se."""
    with override_settings(DJANGO_ADMIN_ENABLED=enabled):
        importlib.reload(config.urls)
        clear_url_caches()
        try:
            yield
        finally:
            pass
    importlib.reload(config.urls)
    clear_url_caches()


class DisabledByDefaultTests(TestCase):
    def test_default_setting_is_off(self):
        from django.conf import settings

        self.assertFalse(settings.DJANGO_ADMIN_ENABLED)

    def test_admin_is_404_even_for_superuser(self):
        root = User.objects.create_superuser("root", password=GOOD)
        self.client.force_login(root)
        for url in ("/admin/", "/admin/login/", "/admin/auth/user/", "/admin/anything/"):
            self.assertEqual(self.client.get(url).status_code, 404, url)
        self.assertEqual(self.client.post("/admin/login/", {"username": "root", "password": GOOD}).status_code, 404)

    def test_menu_has_no_technical_admin_item(self):
        root = User.objects.create_superuser("root", password=GOOD)
        self.client.force_login(root)
        r = self.client.get("/manage/users/")
        self.assertNotIn("Admin técnico", [i["label"] for i in r.context["nav_world"]["items"]])


class EnabledTests(TestCase):
    def setUp(self):
        self.root = User.objects.create_superuser("root", password=GOOD)

    def enroll(self, user):
        mfa.enable(user, mfa.new_secret(), 0)

    def test_menu_item_appears_only_when_enabled(self):
        self.enroll(self.root)
        self.client.force_login(self.root)
        with django_admin(True):
            r = self.client.get("/manage/users/")
            self.assertIn("Admin técnico", [i["label"] for i in r.context["nav_world"]["items"]])

    def test_login_form_still_redirects_to_infrahub_login(self):
        with django_admin(True):
            r = self.client.get("/admin/login/?next=/admin/")
            self.assertRedirects(r, "/login/?next=%2Fadmin%2F", fetch_redirect_response=False)
            r = self.client.post("/admin/login/", {"username": "root", "password": GOOD})
            self.assertEqual(r.status_code, 302)
            self.assertNotIn("_auth_user_id", self.client.session)

    def test_superuser_without_mfa_is_sent_to_setup(self):
        self.client.force_login(self.root)
        with django_admin(True):
            self.assertRedirects(self.client.get("/admin/"), "/account/mfa/", fetch_redirect_response=False)
        self.assertFalse(AuditEvent.objects.filter(action="django_admin_access").exists())

    def test_superuser_with_mfa_enters_and_first_access_is_audited_once(self):
        self.enroll(self.root)
        self.client.force_login(self.root)
        with django_admin(True):
            self.assertEqual(self.client.get("/admin/").status_code, 200)
            self.client.get("/admin/auth/user/")
            self.client.get("/admin/auth/group/")
        events = AuditEvent.objects.filter(action="django_admin_access")
        self.assertEqual(events.count(), 1)
        self.assertEqual((events[0].username, events[0].module), ("root", "admin"))

    def test_every_change_is_audited(self):
        self.enroll(self.root)
        self.client.force_login(self.root)
        with django_admin(True):
            self.client.post("/admin/auth/group/add/", {"name": "G"})
            self.client.post("/admin/auth/group/add/", {"name": "H"})
        self.assertEqual(AuditEvent.objects.filter(action="django_admin_change").count(), 2)

    def test_non_superuser_is_denied_and_audited(self):
        u = make_user("adm", "manage_users", "manage_modules", "view_audit")
        self.client.force_login(u)
        with django_admin(True):
            self.assertEqual(self.client.get("/admin/").status_code, 403)
        e = AuditEvent.objects.get(action="django_admin_denied")
        self.assertEqual((e.username, e.target), ("adm", "adm"))

    def test_anonymous_is_sent_to_login_without_audit_noise(self):
        with django_admin(True):
            r = self.client.get("/admin/")
        self.assertEqual(r.status_code, 302)
        self.assertEqual(AuditEvent.objects.filter(action__startswith="django_admin").count(), 0)


class RestoredAfterwardsTests(TestCase):
    def test_disabled_again_after_helper(self):
        with django_admin(True):
            pass
        self.assertEqual(self.client.get("/admin/").status_code, 404)
