import re

from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings

from . import csp


class CSPTests(TestCase):
    def test_policy_has_nonce_and_blocks_framing_and_plugins(self):
        p = csp.build_policy("abc")
        self.assertIn("script-src 'self' 'nonce-abc'", p)
        self.assertNotIn("script-src 'self' 'unsafe-inline'", p)
        self.assertIn("frame-ancestors 'none'", p)
        self.assertIn("object-src 'none'", p)

    def test_login_page_sends_csp_with_matching_nonce_and_permissions_policy(self):
        r = self.client.get("/login/")
        header = r["Content-Security-Policy"]
        nonce = re.search(r"'nonce-([^']+)'", header).group(1)
        for tag in re.findall(r"<script(?![^>]*\bsrc=)[^>]*>", r.content.decode()):
            self.assertIn(f'nonce="{nonce}"', tag)
        self.assertIn("camera=()", r["Permissions-Policy"])

    def test_nonce_changes_every_request(self):
        a = self.client.get("/login/")["Content-Security-Policy"]
        b = self.client.get("/login/")["Content-Security-Policy"]
        self.assertNotEqual(a, b)

    def test_logged_in_pages_have_no_inline_script_without_nonce(self):
        user = get_user_model().objects.create_superuser("root", password="Zq!9-long-pass-77")
        self.client.force_login(user)
        for url in ("/", "/manage/users/", "/manage/groups/"):
            r = self.client.get(url)
            if r.status_code != 200:
                continue
            nonce = re.search(r"'nonce-([^']+)'", r["Content-Security-Policy"]).group(1)
            html = r.content.decode()
            for tag in re.findall(r"<script(?![^>]*\bsrc=)[^>]*>", html):
                self.assertIn(f'nonce="{nonce}"', tag, url)
            self.assertNotRegex(html, r"\son(click|change|submit|load)=")

    @override_settings(CSP_REPORT_ONLY=True)
    def test_report_only_mode(self):
        r = self.client.get("/login/")
        self.assertIn("Content-Security-Policy-Report-Only", r)
        self.assertNotIn("Content-Security-Policy", r)

    @override_settings(CSP_ENABLED=False)
    def test_can_be_disabled(self):
        self.assertNotIn("Content-Security-Policy", self.client.get("/login/"))

    def test_admin_paths_are_left_out(self):
        self.assertNotIn("Content-Security-Policy", self.client.get("/admin/login/"))
