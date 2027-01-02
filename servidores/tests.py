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


class StatusTests(TestCase):
    def make(self, name, **kw):
        return Server.objects.create(name=name, **kw)

    def test_each_status(self):
        from datetime import timedelta

        from django.utils import timezone

        now = timezone.now()
        s = {
            "never": self.make("a"),
            "stale": self.make("b", last_report=now - timedelta(days=5), agent_installed=True, agent_running=True),
            "no_agent": self.make("c", last_report=now),
            "stopped": self.make("d", last_report=now, agent_installed=True, agent_running=False),
            "ok": self.make("e", last_report=now, agent_installed=True, agent_running=True),
        }
        from .models import status_filters

        filters = status_filters()
        for code, server in s.items():
            self.assertEqual(server.status, code)
            self.assertEqual(list(Server.objects.filter(filters[code])), [server], code)  # exclusivas


class ListAndDetailTests(TestCase):
    def setUp(self):
        from django.utils import timezone

        self.user = make_user("v", "access_servidores", "view_server")
        self.client.force_login(self.user)
        now = timezone.now()
        self.a = Server.objects.create(name="srv01", ip_address="10.0.0.5", os="Windows Server 2022", last_report=now,
                                       agent_installed=True, agent_running=True, agent_version="1.0.0", has_iis=True)
        self.b = Server.objects.create(name="srv02", os="Windows Server 2019")
        InstalledProgram.objects.create(server=self.a, name="7-Zip", version="23.01", last_seen=now)
        InstalledProgram.objects.create(server=self.a, name="Notepad++", version="8.5", scope="user", last_seen=now)
        InstalledProgram.objects.create(server=self.a, name="Velho", version="1", last_seen=now, removed_at=now)
        ProgramChange.objects.create(server=self.a, name="7-Zip", kind="installed", new_version="23.01")
        ProgramChange.objects.create(server=self.a, name="Notepad++", kind="updated", old_version="8.4", new_version="8.5")

    def test_list_cards_and_filters(self):
        r = self.client.get("/servidores/")
        cards = {code: n for code, _, n, _ in r.context["cards"]}
        self.assertEqual((cards[""], cards["ok"], cards["never"]), (2, 1, 1))
        self.assertEqual([s.name for s in self.client.get("/servidores/?status=never").context["servers"]], ["srv02"])
        self.assertEqual([s.name for s in self.client.get("/servidores/?iis=yes").context["servers"]], ["srv01"])
        self.assertEqual([s.name for s in self.client.get("/servidores/?os=Windows Server 2019").context["servers"]], ["srv02"])
        self.assertEqual([s.name for s in self.client.get("/servidores/?q=10.0.0").context["servers"]], ["srv01"])
        row = self.client.get("/servidores/").context["servers"][0]
        self.assertEqual((row.n_programs, row.n_changes), (2, 2))  # sem multiplicar pelos joins

    def test_detail_programs_hide_removed_and_tag_changes(self):
        r = self.client.get(f"/servidores/{self.a.pk}/")
        names = {p.name: p.tag for p in r.context["page"]}
        self.assertEqual(names, {"7-Zip": "new", "Notepad++": "updated"})
        self.assertIn("Velho", [p.name for p in self.client.get(f"/servidores/{self.a.pk}/?removed=1").context["page"]])
        self.assertEqual([p.name for p in self.client.get(f"/servidores/{self.a.pk}/?scope=user").context["page"]], ["Notepad++"])
        self.assertEqual([p.name for p in self.client.get(f"/servidores/{self.a.pk}/?q=23.0").context["page"]], ["7-Zip"])

    def test_detail_tabs_render(self):
        for tab in ("programs", "changes", "info", "lixo"):
            self.assertEqual(self.client.get(f"/servidores/{self.a.pk}/?tab={tab}").status_code, 200)
        self.assertContains(self.client.get(f"/servidores/{self.a.pk}/?tab=changes"), "8.4")
        self.assertEqual(self.client.get("/servidores/9999/").status_code, 404)

    def test_export_csv_escapes_formulas(self):
        InstalledProgram.objects.create(server=self.a, name="=cmd|' /C calc'!A0", last_seen=self.a.last_report)
        r = self.client.get(f"/servidores/{self.a.pk}/programs.csv")
        text = r.content.decode("utf-8-sig")
        self.assertIn("7-Zip", text)
        self.assertIn("'=cmd", text)
        self.assertNotIn("Velho", text)
        self.assertIn("programas-srv01.csv", r["Content-Disposition"])

    def test_views_need_permission(self):
        self.client.force_login(make_user("n", "access_servidores"))
        for url in (f"/servidores/{self.a.pk}/", f"/servidores/{self.a.pk}/programs.csv", "/servidores/"):
            self.assertEqual(self.client.get(url).status_code, 403, url)


class InstallDateTests(TestCase):
    def test_display(self):
        p = InstalledProgram(install_date="20261201")
        self.assertEqual(p.install_date_display, "01/12/2026")
        self.assertEqual(InstalledProgram(install_date="1 Dez").install_date_display, "1 Dez")
        self.assertEqual(InstalledProgram(install_date="").install_date_display, "")


class MenuTests(TestCase):
    def test_menu_has_the_list_and_programs_only(self):
        self.client.force_login(make_user("adm", "access_servidores", "manage_servers", "view_server"))
        r = self.client.get("/servidores/")
        self.assertEqual([i["label"] for i in r.context["nav_world"]["items"]], ["Lista de computadores", "Programas"])
        self.assertTrue(r.context["nav_world"]["items"][0]["active"])
        self.assertFalse(r.context["nav_world"]["items"][1]["active"])
        self.assertContains(r, "Adicionar servidor")  # continua como botão da lista
        self.assertContains(r, "Importar lista")
        self.assertEqual(self.client.get("/servidores/add/").status_code, 200)  # e as páginas existem
        self.assertEqual(self.client.get("/servidores/import/").status_code, 200)

    def test_detail_keeps_the_list_item_active(self):
        s = Server.objects.create(name="srv01")
        self.client.force_login(make_user("v", "access_servidores", "view_server"))
        items = self.client.get(f"/servidores/{s.pk}/").context["nav_world"]["items"]
        self.assertTrue(items[0]["active"])


class ProgramSearchTests(TestCase):
    def setUp(self):
        from django.utils import timezone

        self.client.force_login(make_user("v", "access_servidores", "view_server"))
        now = timezone.now()
        self.s1 = Server.objects.create(name="srv01", ip_address="10.0.0.1", last_report=now, agent_installed=True, agent_running=True)
        self.s2 = Server.objects.create(name="srv02", last_report=now)
        self.s3 = Server.objects.create(name="srv03", is_active=False)
        mk = lambda server, name, version, **kw: InstalledProgram.objects.create(server=server, name=name, version=version, last_seen=now, **kw)  # noqa: E731
        mk(self.s1, "OpenSSL", "3.0.12", publisher="OpenSSL")
        mk(self.s2, "openssl", "1.1.1k")  # maiúsculas diferentes: mesmo programa
        mk(self.s1, "OpenSSL", "1.1.1k", scope="user")
        mk(self.s3, "OpenSSL", "0.9", )  # servidor inativo: não conta
        mk(self.s2, "7-Zip", "23.01")
        mk(self.s2, "OpenSSL Light", "1.0", removed_at=now)  # removido: não conta

    def test_search_groups_by_name_ignoring_case_and_ignores_inactive_and_removed(self):
        r = self.client.get("/servidores/programas/?q=openssl")
        groups = {g["key"]: g for g in r.context["page"]}
        self.assertEqual(list(groups), ["openssl"])
        g = groups["openssl"]
        self.assertEqual(g["n_servers"], 2)
        self.assertEqual(sorted(v for v, _ in g["versions"]), ["1.1.1k", "3.0.12"])
        self.assertEqual(dict(g["versions"])["1.1.1k"], 2)

    def test_search_without_term_lists_all_most_used_first(self):
        keys = [g["key"] for g in self.client.get("/servidores/programas/").context["page"]]
        self.assertEqual(keys, ["openssl", "7-zip"])

    def test_detail_lists_servers_and_filters_by_version_prefix(self):
        r = self.client.get("/servidores/programas/ver/?name=openssl")
        self.assertEqual(sorted((p.server.name, p.version) for p in r.context["page"]),
                         [("srv01", "1.1.1k"), ("srv01", "3.0.12"), ("srv02", "1.1.1k")])
        r = self.client.get("/servidores/programas/ver/?name=openssl&v=1.1.1")
        self.assertEqual(len(r.context["page"]), 2)
        r = self.client.get("/servidores/programas/ver/?name=openssl&scope=user")
        self.assertEqual([p.server.name for p in r.context["page"]], ["srv01"])

    def test_detail_unknown_or_empty_name(self):
        self.assertEqual(self.client.get("/servidores/programas/ver/?name=nada").status_code, 200)
        self.assertRedirects(self.client.get("/servidores/programas/ver/"), "/servidores/programas/")

    def test_export_csv_and_formula_escape(self):
        from django.utils import timezone

        InstalledProgram.objects.create(server=self.s1, name="=evil", version="1", last_seen=timezone.now())
        text = self.client.get("/servidores/programas/ver/export.csv?name=openssl&v=1.1.1").content.decode("utf-8-sig")
        self.assertEqual(text.count("srv0"), 2)
        self.assertNotIn("3.0.12", text)
        evil = self.client.get("/servidores/programas/ver/export.csv?name=%3Devil").content.decode("utf-8-sig")
        self.assertIn("'=evil", evil)

    def test_needs_permission_and_shows_in_menu(self):
        r = self.client.get("/servidores/programas/")
        self.assertIn("Programas", [i["label"] for i in r.context["nav_world"]["items"]])
        self.client.force_login(make_user("n", "access_servidores"))
        for url in ("/servidores/programas/", "/servidores/programas/ver/?name=x", "/servidores/programas/ver/export.csv?name=x"):
            self.assertEqual(self.client.get(url).status_code, 403, url)


class KindTests(TestCase):
    def setUp(self):
        from django.utils import timezone

        self.client.force_login(make_user("v", "access_servidores", "view_server"))
        now = timezone.now()
        self.srv = Server.objects.create(name="srv01", os="Microsoft Windows Server 2022 Standard", last_report=now)
        self.srv2 = Server.objects.create(name="srv02", os="Windows Server 2019 Datacenter")
        self.pc = Server.objects.create(name="pc01", os="Microsoft Windows 11 Pro", last_report=now)
        self.new = Server.objects.create(name="novo")
        for server in (self.srv, self.pc):
            InstalledProgram.objects.create(server=server, name="7-Zip", version="23.01", last_seen=now)
        InstalledProgram.objects.create(server=self.pc, name="Solo no PC", version="1", last_seen=now)

    def test_kind_by_os_name(self):
        self.assertEqual([s.kind for s in (self.srv, self.srv2, self.pc, self.new)], ["server", "server", "pc", "unknown"])
        self.assertEqual(self.pc.kind_label, "PC")
        self.assertEqual(Server(os="windows server 2016").kind, "server")  # sem distinguir maiúsculas

    def test_filter_is_exclusive_and_matches_property(self):
        from .models import KINDS, kind_filter

        seen = []
        for code, _ in KINDS:
            names = sorted(Server.objects.filter(kind_filter(code)).values_list("name", flat=True))
            self.assertTrue(all(Server.objects.get(name=n).kind == code for n in names), code)
            seen += names
        self.assertEqual(sorted(seen), ["novo", "pc01", "srv01", "srv02"])  # cada um em exatamente um tipo

    def test_list_filter_and_column(self):
        get = lambda q: sorted(s.name for s in self.client.get(f"/servidores/?{q}").context["servers"])  # noqa: E731
        self.assertEqual(get("kind=server"), ["srv01", "srv02"])
        self.assertEqual(get("kind=pc"), ["pc01"])
        self.assertEqual(get("kind=unknown"), ["novo"])
        self.assertEqual(len(get("")), 4)
        self.assertEqual(len(get("kind=lixo")), 4)  # valor desconhecido: ignora o filtro
        self.assertContains(self.client.get("/servidores/"), "Servidores e PCs")

    def test_program_search_and_detail_filter_by_kind(self):
        g = lambda q: {x["key"]: x["n_servers"] for x in self.client.get(f"/servidores/programas/?{q}").context["page"]}  # noqa: E731
        self.assertEqual(g(""), {"7-zip": 2, "solo no pc": 1})
        self.assertEqual(g("kind=server"), {"7-zip": 1})
        self.assertEqual(g("kind=pc"), {"7-zip": 1, "solo no pc": 1})
        rows = self.client.get("/servidores/programas/ver/?name=7-zip&kind=pc").context["page"]
        self.assertEqual([p.server.name for p in rows], ["pc01"])
        text = self.client.get("/servidores/programas/ver/export.csv?name=7-zip&kind=server").content.decode("utf-8-sig")
        self.assertIn("srv01", text)
        self.assertNotIn("pc01", text)
        self.assertIn("Servidor", text)  # coluna Tipo

    def test_links_keep_the_kind(self):
        r = self.client.get("/servidores/programas/?kind=pc")
        self.assertContains(r, "&kind=pc")


# ---------------------------------------------------------------- Vulnerabilidades
from django.utils import timezone as _tz

from . import versions as _v
from .models import Vulnerability


class VersionTests(TestCase):
    def test_parse_only_clean_versions(self):
        self.assertEqual(_v.parse("3.0.13"), (3, 0, 13))
        self.assertEqual(_v.parse(" v1.2 "), (1, 2))
        for bad in ("", "2.0-beta", "8 Update 451", "1.2.x"):
            self.assertIsNone(_v.parse(bad), bad)

    def test_compare_pads_with_zeros_and_is_numeric(self):
        self.assertEqual(_v.compare((3, 0), (3, 0, 0)), 0)
        self.assertEqual(_v.compare((3, 0, 9), (3, 0, 13)), -1)  # 9 < 13, não por texto
        self.assertEqual(_v.compare((10,), (9, 9, 9)), 1)

    def test_status_ranges(self):
        s = _v.status_of
        self.assertEqual(s("3.0.9", "", "3.0.13"), "affected")
        self.assertIsNone(s("3.0.13", "", "3.0.13"))          # a versão corrigida já não é afetada
        self.assertIsNone(s("2.9", "3.0.0", "3.0.13"))        # abaixo do intervalo
        self.assertEqual(s("3.0.0", "3.0.0", "3.0.13"), "affected")
        self.assertEqual(s("3.1", "3.0.0", ""), "affected")
        self.assertEqual(s("2.0-beta", "", "3.0"), "unknown")  # não comparável: a rever, nunca ignorada
        self.assertEqual(s("", "", "3.0"), "unknown")
        self.assertEqual(s("qualquer", "", ""), "affected")    # sem limites = todas as versões


class VulnerabilityTests(TestCase):
    def setUp(self):
        now = _tz.now()
        self.srv = Server.objects.create(name="srv01", os="Windows Server 2022", last_report=now)
        self.pc = Server.objects.create(name="pc01", os="Windows 11 Pro", last_report=now)
        self.off = Server.objects.create(name="old", os="Windows 11 Pro", is_active=False)
        for srv, name, ver in [(self.srv, "OpenSSL 3.0.1 (64-bit)", "3.0.1"), (self.pc, "OpenSSL", "3.0.13"),
                               (self.off, "OpenSSL", "3.0.1"), (self.pc, "OpenSSL Light", "weird")]:
            InstalledProgram.objects.create(server=srv, name=name, version=ver, last_seen=now)
        InstalledProgram.objects.create(server=self.srv, name="OpenSSL antigo", version="1.0", last_seen=now, removed_at=now)
        self.vuln = Vulnerability.objects.create(title="OpenSSL < 3.0.13", names="openssl", fixed_version="3.0.13")

    def test_matches_active_only_and_flags_unknown(self):
        rows = {(p.server.name, p.name): st for p, st in _v.matches(self.vuln)}
        self.assertEqual(rows, {("srv01", "OpenSSL 3.0.1 (64-bit)"): "affected", ("pc01", "OpenSSL Light"): "unknown"})
        self.assertEqual(_v.summary(_v.matches(self.vuln)), {"servers": 1, "pcs": 0, "unknown": 1, "other": 0})

    def test_permissions(self):
        url = f"/servidores/vulnerabilidades/{self.vuln.pk}/"
        self.client.force_login(make_user("ver", "access_servidores", "view_server"))
        self.assertEqual(self.client.get("/servidores/vulnerabilidades/").status_code, 403)  # ver computadores não basta
        self.client.force_login(make_user("v2", "access_servidores", "view_vulnerabilities"))
        self.assertEqual(self.client.get(url).status_code, 200)
        self.assertEqual(self.client.get("/servidores/vulnerabilidades/nova/").status_code, 403)
        self.assertEqual(self.client.post(url + "apagar/").status_code, 403)
        self.assertTrue(Vulnerability.objects.exists())

    def test_add_edit_delete_are_audited(self):
        self.client.force_login(make_user("adm", "access_servidores", "view_vulnerabilities", "manage_vulnerabilities"))
        r = self.client.post("/servidores/vulnerabilidades/nova/", {
            "title": "Java", "names": "java\n7-zip", "min_version": "", "fixed_version": "8.0.451", "severity": "high",
            "reference": "CVE-2026-1", "note": ""})
        v = Vulnerability.objects.get(title="Java")
        self.assertRedirects(r, f"/servidores/vulnerabilidades/{v.pk}/")
        self.assertEqual(v.created_by.username, "adm")
        self.client.post(f"/servidores/vulnerabilidades/{v.pk}/editar/", {
            "title": "Java 2", "names": "java", "min_version": "", "fixed_version": "8.0.451", "severity": "low",
            "reference": "", "note": ""})
        self.client.post(f"/servidores/vulnerabilidades/{v.pk}/apagar/")
        self.assertFalse(Vulnerability.objects.filter(pk=v.pk).exists())
        for action in ("vulnerability_added", "vulnerability_edited", "vulnerability_deleted"):
            self.assertTrue(AuditEvent.objects.filter(action=action, module="servidores").exists(), action)

    def test_form_rejects_bad_input(self):
        from .forms import VulnerabilityForm
        base = {"title": "x", "names": "openssl", "severity": "high", "min_version": "", "fixed_version": "3.0.13"}
        self.assertTrue(VulnerabilityForm(base).is_valid())
        for change in ({"names": "  \n "}, {"names": "ab"}, {"fixed_version": "3.0-beta"}, {"min_version": "4.0"}):
            self.assertFalse(VulnerabilityForm({**base, **change}).is_valid(), change)

    def test_detail_filters_and_csv(self):
        self.client.force_login(make_user("v", "access_servidores", "view_vulnerabilities"))
        url = f"/servidores/vulnerabilidades/{self.vuln.pk}/"
        body = self.client.get(url + "?kind=server").content.decode()
        self.assertIn("srv01", body)
        self.assertNotIn("pc01", body)
        csv_text = self.client.get(url + "export.csv").content.decode("utf-8")
        self.assertIn("srv01", csv_text)
        self.assertIn("Versão não comparável", csv_text)
        self.assertNotIn(";old;", csv_text)

    def test_reference_link_only_for_https(self):
        v = Vulnerability(reference="javascript:alert(1)")
        self.assertEqual(v.reference_url, "")
        self.assertEqual(Vulnerability(reference="https://nvd.nist.gov/x").reference_url, "https://nvd.nist.gov/x")

    def test_list_page(self):
        self.client.force_login(make_user("v", "access_servidores", "view_vulnerabilities"))
        self.assertContains(self.client.get("/servidores/vulnerabilidades/"), "OpenSSL &lt; 3.0.13")


# ---------------------------------------------------------------- Vulnerabilidades: destinatários e e-mail
from unittest import mock as _mock

from django.core.exceptions import ValidationError as _VE

from portal import notify as _notify

from . import vulnmail as _vm
from .models import VulnEmailLog, VulnRecipient, VulnSettings


class DomainRuleTests(TestCase):
    def test_exact_domain_only(self):
        for ok in ("ana@bca.cv", "ANA@BCA.CV"):
            self.assertTrue(_vm.domain_allowed(ok, ["bca.cv"]), ok)
        for bad in ("ana@outlook.com", "ana@bca.cv.outlook.com", "ana@bca.cv@outlook.com", "ana@sub.bca.cv",
                    "ana@bca.cv, bob@outlook.com", "ana@bca.cv;bob@outlook.com", "Ana <ana@bca.cv>", "", "ana"):
            self.assertFalse(_vm.domain_allowed(bad, ["bca.cv"]), bad)

    def test_no_domains_means_nothing_allowed(self):
        self.assertFalse(_vm.domain_allowed("ana@bca.cv", []))

    def test_clean_email_single_address(self):
        with self.assertRaises(_VE):
            _vm.clean_email("a@bca.cv b@bca.cv")


class VulnEmailTests(TestCase):
    def setUp(self):
        now = _tz.now()
        srv = Server.objects.create(name="srv-secreto", os="Windows Server 2022", last_report=now)
        InstalledProgram.objects.create(server=srv, name="OpenSSL", version="3.0.1", last_seen=now)
        self.vuln = Vulnerability.objects.create(title="OpenSSL antigo", names="openssl", fixed_version="3.0.13")
        self.admin = make_user("adm", "access_servidores", "view_vulnerabilities", "manage_vulnerabilities")
        self.client.force_login(self.admin)
        VulnRecipient.objects.create(email="ana@bca.cv")

    def test_recipient_form_enforces_domain(self):
        r = self.client.post("/servidores/vulnerabilidades/destinatarios/", {"email": "x@outlook.com", "name": ""})
        self.assertContains(r, "Só são aceites endereços da empresa")
        self.assertFalse(VulnRecipient.objects.filter(email="x@outlook.com").exists())
        self.client.post("/servidores/vulnerabilidades/destinatarios/", {"email": "Bob@BCA.cv", "name": "Bob"})
        self.assertTrue(VulnRecipient.objects.filter(email="bob@bca.cv").exists())
        r = self.client.post("/servidores/vulnerabilidades/destinatarios/", {"email": "bob@bca.cv", "name": ""})
        self.assertContains(r, "já está na lista")

    def test_send_goes_only_to_allowed_and_has_no_machine_names(self):
        VulnRecipient.objects.create(email="fora@outlook.com")  # entrou à mão na base de dados
        with _mock.patch.object(_notify, "deliver") as deliver:
            r = self.client.post(f"/servidores/vulnerabilidades/{self.vuln.pk}/enviar/")
        self.assertRedirects(r, f"/servidores/vulnerabilidades/{self.vuln.pk}/")
        cfg, subject, text, html, recipients = deliver.call_args.args
        self.assertEqual(recipients, ["ana@bca.cv"])
        self.assertNotIn("srv-secreto", text + html)
        self.assertIn("Servidores afetados: 1", text)
        self.assertTrue(VulnEmailLog.objects.get().ok)
        self.assertTrue(AuditEvent.objects.filter(action="vulnerability_email_sent", module="servidores").exists())

    def test_no_domains_no_send(self):
        s = VulnSettings.load()
        s.allowed_domains = ""
        s.save()
        with _mock.patch.object(_notify, "deliver") as deliver:
            self.client.post(f"/servidores/vulnerabilidades/{self.vuln.pk}/enviar/")
        deliver.assert_not_called()
        self.assertFalse(VulnEmailLog.objects.get().ok)

    def test_inactive_recipient_is_skipped(self):
        VulnRecipient.objects.update(is_active=False)
        with _mock.patch.object(_notify, "deliver") as deliver:
            self.client.post(f"/servidores/vulnerabilidades/{self.vuln.pk}/enviar/")
        deliver.assert_not_called()

    def test_transport_error_is_reported_and_logged(self):
        with _mock.patch.object(_notify, "deliver", side_effect=_notify.SendError("Servidor SMTP não configurado.")):
            r = self.client.post(f"/servidores/vulnerabilidades/{self.vuln.pk}/enviar/", follow=True)
        self.assertContains(r, "Não foi enviado: Servidor SMTP não configurado.")
        self.assertFalse(VulnEmailLog.objects.get().ok)

    def test_link_uses_base_url_and_html_is_escaped(self):
        from portal.models import NotificationSettings
        cfg = NotificationSettings.load()
        cfg.base_url = "https://infrahub.bca.cv/"
        cfg.save()
        self.vuln.title = "<script>x</script>"
        subject, text, html = _vm.build_message(self.vuln, {"servers": 1, "pcs": 0, "unknown": 0, "other": 0}, cfg.base_url)
        self.assertIn(f"https://infrahub.bca.cv/servidores/vulnerabilidades/{self.vuln.pk}/", text)
        self.assertNotIn("<script>", html)

    def test_only_managers_can_send_or_edit_recipients(self):
        self.client.force_login(make_user("v", "access_servidores", "view_vulnerabilities"))
        self.assertEqual(self.client.get("/servidores/vulnerabilidades/destinatarios/").status_code, 403)
        self.assertEqual(self.client.post(f"/servidores/vulnerabilidades/{self.vuln.pk}/enviar/").status_code, 403)

    def test_domains_form_validation(self):
        r = self.client.post("/servidores/vulnerabilidades/destinatarios/dominios/", {"allowed_domains": "bca.cv\nnao é domínio"}, follow=True)
        self.assertContains(r, "não é um domínio válido")
        self.assertEqual(VulnSettings.load().domains, ["bca.cv"])
        self.client.post("/servidores/vulnerabilidades/destinatarios/dominios/", {"allowed_domains": "@BCA.cv, outro.cv"})
        self.assertEqual(VulnSettings.load().domains, ["bca.cv", "outro.cv"])


# ---------------------------------------------------------------- Vulnerabilidades: envio automático e resolução
from datetime import timedelta as _td

from . import vulnalerts as _va


class AutoAlertTests(TestCase):
    def setUp(self):
        self.now = _tz.now()
        self.s1 = Server.objects.create(name="a1", os="Windows Server 2022", last_report=self.now)
        self.s2 = Server.objects.create(name="a2", os="Windows 11", last_report=self.now)
        self.p1 = InstalledProgram.objects.create(server=self.s1, name="OpenSSL", version="3.0.1", last_seen=self.now)
        self.vuln = Vulnerability.objects.create(title="OpenSSL", names="openssl", fixed_version="3.0.13")
        VulnRecipient.objects.create(email="ana@bca.cv")
        patcher = _mock.patch.object(_notify, "deliver")
        self.deliver = patcher.start()
        self.addCleanup(patcher.stop)

    def run_(self, **kw):
        return _va.run(now=self.now, **kw)

    def test_sends_once_then_only_for_new_machines(self):
        self.run_()
        self.assertEqual(self.deliver.call_count, 1)
        self.vuln.refresh_from_db()
        self.assertEqual(self.vuln.notified_servers, [self.s1.pk])
        self.run_()
        self.assertEqual(self.deliver.call_count, 1)  # nada de novo
        InstalledProgram.objects.create(server=self.s2, name="OpenSSL", version="3.0.2", last_seen=self.now)
        self.assertIn("20 horas", " ".join(self.run_()))  # há novo, mas já houve um resumo hoje
        self.assertEqual(self.deliver.call_count, 1)
        VulnEmailLog.objects.update(at=self.now - _td(hours=25))
        self.run_()
        self.assertEqual(self.deliver.call_count, 2)

    def test_dry_run_changes_nothing(self):
        out = self.run_(dry_run=True)
        self.assertIn("enviaria", out[0])
        self.deliver.assert_not_called()
        self.assertFalse(VulnEmailLog.objects.exists())

    def test_auto_notify_off_and_no_recipients(self):
        self.vuln.auto_notify = False
        self.vuln.save()
        self.run_()
        self.deliver.assert_not_called()
        self.vuln.auto_notify = True
        self.vuln.save()
        VulnRecipient.objects.update(is_active=False)
        self.assertIn("não há destinatários", " ".join(self.run_()))
        self.deliver.assert_not_called()

    def test_failed_send_is_retried_next_run(self):
        self.deliver.side_effect = _notify.SendError("sem SMTP")
        self.assertIn("FALHOU", " ".join(self.run_()))
        self.vuln.refresh_from_db()
        self.assertEqual(self.vuln.notified_servers, [])
        self.deliver.side_effect = None
        self.run_()
        self.assertEqual(self.deliver.call_count, 2)

    def test_resolved_when_clean_and_notifies_once(self):
        self.run_()
        self.p1.removed_at = self.now
        self.p1.save()
        self.assertIn("resolvida", " ".join(self.run_()))
        self.vuln.refresh_from_db()
        self.assertIsNotNone(self.vuln.resolved_at)
        self.assertEqual(self.deliver.call_count, 2)  # resumo + resolução
        self.assertIn("resolvida", self.deliver.call_args.args[1].lower())
        self.run_()
        self.assertEqual(self.deliver.call_count, 2)  # não repete

    def test_stale_machine_keeps_it_open(self):
        self.s1.last_report = self.now - _td(days=30)  # deixou de reportar, o programa continua registado
        self.s1.save()
        self.run_()
        self.vuln.refresh_from_db()
        self.assertIsNone(self.vuln.resolved_at)

    def test_reopens_and_renotifies(self):
        self.vuln.resolved_at = self.now - _td(days=2)
        self.vuln.save()
        self.assertIn("reaberta", " ".join(self.run_()))
        self.vuln.refresh_from_db()
        self.assertIsNone(self.vuln.resolved_at)
        self.assertEqual(self.deliver.call_count, 1)

    def test_cleaned_machine_is_renotified_if_it_returns(self):
        self.run_()
        InstalledProgram.objects.create(server=self.s2, name="OpenSSL", version="3.0.2", last_seen=self.now)
        self.p1.removed_at = self.now
        self.p1.save()
        VulnEmailLog.objects.update(at=self.now - _td(hours=25))
        self.run_()  # s2 é nova; s1 saiu da lista de avisados
        self.p1.removed_at = None
        self.p1.save()
        VulnEmailLog.objects.update(at=self.now - _td(hours=25))
        self.run_()
        self.assertEqual(self.deliver.call_count, 3)

    def test_command_runs(self):
        from django.core.management import call_command
        from io import StringIO
        out = StringIO()
        call_command("send_vulnerability_alerts", "--dry-run", stdout=out)
        self.assertIn("simulação", out.getvalue())


class RejectedReportsBannerTests(TestCase):
    def setUp(self):
        AuditEvent.objects.create(action="server_report_rejected", target="pc01", module="servidores",
                                  detail="IP 10.9.9.9 diferente do esperado (10.0.0.5)")

    def test_manager_sees_rejected_reports(self):
        self.client.force_login(make_user("m", "access_servidores", "view_server", "manage_servers"))
        r = self.client.get("/servidores/")
        self.assertContains(r, "foram recusados")
        self.assertContains(r, "pc01")

    def test_viewer_without_manage_does_not(self):
        self.client.force_login(make_user("v2", "access_servidores", "view_server"))
        self.assertNotContains(self.client.get("/servidores/"), "foram recusados")

    def test_old_events_are_ignored(self):
        from datetime import timedelta

        from django.utils import timezone

        AuditEvent.objects.update(created_at=timezone.now() - timedelta(days=10))
        self.client.force_login(make_user("m2", "access_servidores", "view_server", "manage_servers"))
        self.assertNotContains(self.client.get("/servidores/"), "foram recusados")
