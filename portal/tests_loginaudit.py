from django.contrib.auth.models import User
from django.test import RequestFactory, TestCase

from portal.clientip import client_ip

from .audit import module_of
from .models import AuditEvent
from .tests_modules import make_user


class LoginAuditTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user("ana", password="Zq!9-long-pass-77")

    def events(self, action):
        return AuditEvent.objects.filter(action=action)

    def test_successful_login_and_logout_are_logged(self):
        self.client.post("/login/", {"username": "ana", "password": "Zq!9-long-pass-77"}, REMOTE_ADDR="10.1.2.3")
        e = self.events("login_success").get()
        self.assertEqual((e.username, e.module, e.ip_address), ("ana", "admin", "10.1.2.3"))
        self.client.post("/logout/", REMOTE_ADDR="10.1.2.3")
        self.assertEqual(self.events("logout").get().username, "ana")

    def test_failed_login_is_logged_without_the_password(self):
        self.client.post("/login/", {"username": "ana", "password": "SENHA-ERRADA-123"}, REMOTE_ADDR="10.9.9.9")
        e = self.events("login_failed").get()
        self.assertEqual((e.target, e.username, e.ip_address, e.module), ("ana", "", "10.9.9.9", "admin"))
        text = " ".join(AuditEvent.objects.values_list("detail", flat=True)) + e.target
        self.assertNotIn("SENHA-ERRADA-123", text)

    def test_failed_login_with_unknown_or_hostile_username(self):
        self.client.post("/login/", {"username": "nao\x01existe\nfoo" + "x" * 500, "password": "x"})
        e = self.events("login_failed").get()
        self.assertNotIn("\x01", e.target)
        self.assertNotIn("\n", e.target)
        self.assertLessEqual(len(e.target), 150)
        self.assertEqual(e.username, "")  # nomes tentados não poluem o filtro de utilizadores

    def test_login_events_show_in_audit_page(self):
        admin = make_user("adm", "view_audit")
        self.client.post("/login/", {"username": "ana", "password": "x"})
        self.client.force_login(admin)
        r = self.client.get("/manage/audit/?action=login_failed")
        self.assertEqual(len(r.context["page"]), 1)
        self.assertNotIn("ana", [e.username for e in r.context["page"]])

    def test_failed_api_token_is_logged(self):
        self.client.post("/api/sign/", HTTP_AUTHORIZATION="Bearer lixo", REMOTE_ADDR="10.7.7.7")
        e = self.events("api_auth_failed").get()
        self.assertEqual((e.module, e.ip_address), ("certhub", "10.7.7.7"))
        self.assertNotIn("lixo", e.detail + e.target)

    def test_actions_map_to_modules(self):
        self.assertEqual(module_of("login_failed"), "admin")
        self.assertEqual(module_of("logout"), "admin")
        self.assertEqual(module_of("api_auth_failed"), "certhub")


class ClientIpTests(TestCase):
    def test_uses_remote_addr_only_and_ignores_forwarded_header(self):
        # um cliente que envie X-Forwarded-For não consegue mudar o IP registado: quem o trata é o waitress
        req = RequestFactory().get("/", REMOTE_ADDR="10.0.0.5", HTTP_X_FORWARDED_FOR="9.9.9.9")
        self.assertEqual(client_ip(req), "10.0.0.5")

    def test_invalid_or_missing_is_none(self):
        self.assertIsNone(client_ip(RequestFactory().get("/", REMOTE_ADDR="lixo")))
        req = RequestFactory().get("/")
        del req.META["REMOTE_ADDR"]
        self.assertIsNone(client_ip(req))

    def test_ipv6(self):
        self.assertEqual(client_ip(RequestFactory().get("/", REMOTE_ADDR="2001:DB8::1")), "2001:db8::1")


class WaitressProxyConfigTests(TestCase):
    """Garante o que o web.config.example pede ao waitress: só confia no IIS local e só no X-Forwarded-For."""

    def run_app(self, peer, xff):
        from waitress.proxy_headers import proxy_headers_middleware

        seen = {}

        def app(environ, start_response):
            seen["ip"] = environ["REMOTE_ADDR"]
            seen["fwd_host"] = environ.get("HTTP_X_FORWARDED_HOST")
            start_response("200 OK", [])
            return [b""]

        wrapped = proxy_headers_middleware(app, trusted_proxy="127.0.0.1", trusted_proxy_count=1,
                                           trusted_proxy_headers={"x-forwarded-for"}, clear_untrusted=True)
        env = {"REMOTE_ADDR": peer, "HTTP_X_FORWARDED_FOR": xff, "HTTP_X_FORWARDED_HOST": "evil.example"}
        wrapped(env, lambda *a: None)
        return seen

    def test_header_from_iis_local_is_used(self):
        self.assertEqual(self.run_app("127.0.0.1", "10.20.30.40")["ip"], "10.20.30.40")

    def test_header_from_anyone_else_is_ignored(self):
        self.assertEqual(self.run_app("10.5.5.5", "9.9.9.9")["ip"], "10.5.5.5")

    def test_other_forwarded_headers_are_dropped(self):
        self.assertIsNone(self.run_app("127.0.0.1", "10.20.30.40")["fwd_host"])

    def test_client_chain_cannot_override_the_iis_value(self):
        # o cliente enviou "9.9.9.9" e o IIS acrescentou o IP real à direita: conta o último
        self.assertEqual(self.run_app("127.0.0.1", "9.9.9.9, 10.20.30.40")["ip"], "10.20.30.40")
