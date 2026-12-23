import json

from django.test import TestCase

from portal.models import AuditEvent, RateEvent
from portal.tests_modules import make_user

from .models import InstalledProgram, ProgramChange, ReportToken, Server

URL = "/api/servers/report/"


def body(hostname="srv01", programs=None, **extra):
    programs = [prog("Base")] if programs is None else programs
    data = {"hostname": hostname, "os": "Windows Server 2022", "agent": {"installed": True, "version": "1.0.0", "running": True},
            "has_iis": False, "programs": list(programs)}
    data.update(extra)
    return json.dumps(data)


def prog(name, version="1.0", scope="machine"):
    return {"name": name, "version": version, "publisher": "ACME", "install_date": "20261201", "scope": scope}


class ReportApiTests(TestCase):
    def setUp(self):
        self.token = ReportToken(name="t")
        self.raw = self.token.set_new_token()
        self.token.save()
        self.server = Server.objects.create(name="SRV01", ip_address="10.0.0.5")

    def post(self, data=None, token=None, ip="10.0.0.5"):
        return self.client.post(URL, data if data is not None else body(), content_type="application/json",
                                HTTP_AUTHORIZATION=f"Bearer {token or self.raw}", REMOTE_ADDR=ip)

    def test_name_is_stored_lowercase(self):
        self.assertEqual(self.server.name, "srv01")

    def test_valid_report_is_saved(self):
        r = self.post(body(programs=[prog("7-Zip")]))
        self.assertEqual(r.status_code, 200)
        self.server.refresh_from_db()
        self.assertIsNotNone(self.server.last_report)
        self.assertTrue(self.server.agent_running)
        self.assertEqual(self.server.agent_version, "1.0.0")
        self.assertEqual(self.server.programs.count(), 1)
        self.assertEqual(ReportToken.objects.get().last_used is not None, True)

    def test_hostname_is_case_insensitive(self):
        self.assertEqual(self.post(body(hostname="SRV01")).status_code, 200)

    def test_missing_or_wrong_token_is_401_and_audited(self):
        self.assertEqual(self.post(token="nope").status_code, 401)
        r = self.client.post(URL, body(), content_type="application/json", REMOTE_ADDR="10.0.0.5")
        self.assertEqual(r.status_code, 401)
        self.assertEqual(AuditEvent.objects.filter(action="server_report_auth_failed", module="servidores").count(), 2)

    def test_expired_or_inactive_token_is_refused(self):
        self.token.is_active = False
        self.token.save()
        self.assertEqual(self.post().status_code, 401)

    def test_invalid_tokens_block_the_ip(self):
        from portal import ratelimit

        for _ in range(ratelimit.FAIL_MAX):
            self.post(token="nope", ip="10.9.9.9")
        self.assertEqual(self.post(token=self.raw, ip="10.9.9.9").status_code, 429)

    def test_unknown_server_is_403_and_audited(self):
        r = self.post(body(hostname="intruso"))
        self.assertEqual(r.status_code, 403)
        self.assertTrue(AuditEvent.objects.filter(action="server_report_rejected", target="intruso").exists())
        self.assertFalse(Server.objects.filter(name="intruso").exists())

    def test_wrong_ip_is_403(self):
        self.assertEqual(self.post(ip="10.0.0.99").status_code, 403)
        self.server.refresh_from_db()
        self.assertIsNone(self.server.last_report)

    def test_server_without_expected_ip_accepts_any_ip(self):
        Server.objects.create(name="srv02")
        self.assertEqual(self.post(body(hostname="srv02"), ip="10.7.7.7").status_code, 200)

    def test_inactive_server_is_refused(self):
        self.server.is_active = False
        self.server.save()
        self.assertEqual(self.post().status_code, 403)

    def test_bad_payloads_are_400(self):
        for data in ("não é json", "[]", json.dumps({"os": "x"}), json.dumps({"hostname": "srv01", "programs": "x"}),
                     json.dumps({"hostname": "srv01", "programs": None}), json.dumps({"hostname": "srv01", "programs": []})):
            self.assertEqual(self.post(data).status_code, 400, data)

    def test_get_is_not_allowed(self):
        self.assertEqual(self.client.get(URL).status_code, 405)

    def test_module_off_refuses(self):
        from portal.models import ModuleState

        ModuleState.objects.create(key="servidores", enabled=False)
        self.assertEqual(self.post().status_code, 401)

    def test_long_values_are_truncated_and_junk_programs_ignored(self):
        self.post(body(programs=[prog("x" * 500), {"version": "1"}, "lixo", prog("")]))
        self.assertEqual(self.server.programs.count(), 1)
        self.assertEqual(len(self.server.programs.get().name), 255)

    def test_rate_limit_per_ip(self):
        from portal import ratelimit

        for _ in range(ratelimit.REQ_MAX):
            RateEvent.objects.create(key="apireq:report-10.0.0.5")
        self.assertEqual(self.post().status_code, 429)


class ChangeHistoryTests(TestCase):
    def setUp(self):
        t = ReportToken(name="t")
        self.raw = t.set_new_token()
        t.save()
        self.server = Server.objects.create(name="srv01")

    def send(self, programs):
        r = self.client.post(URL, body(programs=programs), content_type="application/json",
                             HTTP_AUTHORIZATION=f"Bearer {self.raw}", REMOTE_ADDR="10.0.0.5")
        self.assertEqual(r.status_code, 200)
        return r.json()["changes"]

    def test_first_report_is_baseline_without_changes(self):
        self.send([prog("A"), prog("B")])
        self.assertEqual(ProgramChange.objects.count(), 0)
        self.assertEqual(self.server.programs.count(), 2)

    def test_install_update_remove_and_reinstall(self):
        self.send([prog("A", "1")])
        self.assertEqual(self.send([prog("A", "1"), prog("B", "2")]), {"installed": 1, "removed": 0, "updated": 0})
        self.assertEqual(self.send([prog("A", "2"), prog("B", "2")]), {"installed": 0, "removed": 0, "updated": 1})
        change = ProgramChange.objects.get(kind="updated")
        self.assertEqual((change.old_version, change.new_version), ("1", "2"))
        self.assertEqual(self.send([prog("A", "2")]), {"installed": 0, "removed": 1, "updated": 0})
        self.assertIsNotNone(InstalledProgram.objects.get(name="B").removed_at)
        self.assertEqual(self.send([prog("A", "2"), prog("B", "2")]), {"installed": 1, "removed": 0, "updated": 0})
        self.assertIsNone(InstalledProgram.objects.get(name="B").removed_at)

    def test_same_report_twice_changes_nothing(self):
        self.send([prog("A")])
        self.assertEqual(self.send([prog("A")]), {"installed": 0, "removed": 0, "updated": 0})
        self.assertEqual(ProgramChange.objects.count(), 0)

    def test_machine_and_user_scope_are_separate(self):
        self.send([prog("A", scope="machine"), prog("A", scope="user")])
        self.assertEqual(self.server.programs.count(), 2)


class AccessTests(TestCase):
    def test_list_needs_module_access_and_view_permission(self):
        Server.objects.create(name="srv01")
        self.client.force_login(make_user("a", "view_server"))
        self.assertEqual(self.client.get("/servidores/").status_code, 403)  # sem acesso ao módulo
        self.client.force_login(make_user("b", "access_servidores"))
        self.assertEqual(self.client.get("/servidores/").status_code, 403)  # sem view_server
        self.client.force_login(make_user("c", "access_servidores", "view_server"))
        r = self.client.get("/servidores/")
        self.assertContains(r, "srv01")

    def test_anonymous_is_redirected(self):
        self.assertEqual(self.client.get("/servidores/").status_code, 302)

    def test_administrators_group_gets_the_new_permissions(self):
        from django.contrib.auth.models import Group

        codes = {f"{p.content_type.app_label}.{p.codename}" for p in Group.objects.get(name="Administradores").permissions.all()}
        self.assertIn("servidores.access_servidores", codes)
        self.assertIn("servidores.manage_servers", codes)


class CommandTests(TestCase):
    def test_import_and_token(self):
        import tempfile
        from io import StringIO

        from django.core.management import call_command

        with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False, encoding="utf-8-sig") as f:
            f.write("Name,OperatingSystem,IPv4Address\nSRV01,Windows Server 2022,10.0.0.5\nSRV02,Windows Server 2019,\n,,\n")
        out = StringIO()
        call_command("servidores_import", f.name, stdout=out)
        self.assertEqual(Server.objects.count(), 2)
        self.assertEqual(Server.objects.get(name="srv01").ip_address, "10.0.0.5")
        call_command("servidores_import", f.name, stdout=out)
        self.assertEqual(Server.objects.count(), 2)
        call_command("servidores_token", stdout=out)
        call_command("servidores_token", stdout=out)
        self.assertEqual(ReportToken.objects.filter(is_active=True).count(), 1)
        self.assertEqual(ReportToken.objects.count(), 2)


class ImportScreenTests(TestCase):
    CSV = "Name,OperatingSystem,IPv4Address\nSRV01,Windows Server 2022,10.0.0.5\nSRV02,,\nbad name!,x,\nSRV03,x,999.1.1.1\nsrv01,x,\n"

    def setUp(self):
        self.admin = make_user("adm", "access_servidores", "manage_servers")

    def upload(self, content=None, user=None):
        from django.core.files.uploadedfile import SimpleUploadedFile

        self.client.force_login(user or self.admin)
        data = (self.CSV if content is None else content)
        return self.client.post("/servidores/import/", {"file": SimpleUploadedFile("s.csv", data.encode("utf-8-sig"))})

    def test_import_creates_updates_and_reports_skipped(self):
        r = self.upload()
        self.assertEqual(r.status_code, 200)
        res = r.context["result"]
        self.assertEqual((res["created"], res["updated"], len(res["skipped"])), (2, 0, 3))
        self.assertEqual(Server.objects.get(name="srv01").ip_address, "10.0.0.5")
        self.assertEqual(self.upload().context["result"]["updated"], 2)  # repetir não duplica
        self.assertEqual(Server.objects.count(), 2)
        self.assertTrue(AuditEvent.objects.filter(action="servers_imported", module="servidores").exists())

    def test_semicolon_csv_and_missing_name_column(self):
        self.assertEqual(self.upload("Name;IPv4Address\nsrv09;10.1.1.1\n").context["result"]["created"], 1)
        r = self.upload("Foo,Bar\n1,2\n")
        self.assertIsNone(r.context["result"])
        self.assertContains(r, "coluna")

    def test_requires_manage_permission(self):
        r = self.upload(user=make_user("v", "access_servidores", "view_server"))
        self.assertEqual(r.status_code, 403)
        self.assertEqual(Server.objects.count(), 0)

    def test_reactivates_an_inactive_server(self):
        Server.objects.create(name="srv01", is_active=False)
        self.upload("Name\nsrv01\n")
        self.assertTrue(Server.objects.get(name="srv01").is_active)


class AddServerTests(TestCase):
    def setUp(self):
        self.client.force_login(make_user("adm", "access_servidores", "manage_servers", "view_server"))

    def test_add_server(self):
        r = self.client.post("/servidores/add/", {"name": " BCADSIEP01 ", "ip_address": "10.0.0.5", "os": ""})
        self.assertRedirects(r, "/servidores/")
        s = Server.objects.get()
        self.assertEqual((s.name, s.ip_address), ("bcadsiep01", "10.0.0.5"))
        self.assertTrue(AuditEvent.objects.filter(action="server_added", target="bcadsiep01", module="servidores").exists())

    def test_rejects_duplicates_bad_names_and_bad_ip(self):
        Server.objects.create(name="srv01")
        for data in ({"name": "SRV01"}, {"name": "srv 02"}, {"name": "srv.bca.ad/x"}, {"name": "srv03", "ip_address": "999.1.1.1"}):
            r = self.client.post("/servidores/add/", data)
            self.assertEqual(r.status_code, 200, data)
            self.assertTrue(r.context["form"].errors, data)
        self.assertEqual(Server.objects.count(), 1)

    def test_requires_manage_permission(self):
        self.client.force_login(make_user("v", "access_servidores", "view_server"))
        self.assertEqual(self.client.get("/servidores/add/").status_code, 403)
        self.assertEqual(self.client.post("/servidores/add/", {"name": "x1"}).status_code, 403)
