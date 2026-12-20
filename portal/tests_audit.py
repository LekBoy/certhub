import datetime
import json
from unittest import mock

from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase
from django.utils import timezone

from signing.models import SigningCertificate, SiteSettings
from signing.signer import SigningError

from .audit import module_of, record_event
from .models import AuditEvent
from .tests_modules import make_user


class AuditModuleTests(TestCase):
    def setUp(self):
        self.admin = make_user("adm", "view_audit", "manage_users")
        self.client.force_login(self.admin)

    def test_module_inferred_from_action(self):
        self.assertEqual(module_of("certificate_created"), "certhub")
        self.assertEqual(module_of("user_created"), "admin")
        self.assertEqual(module_of("coisa_nova", "/certhub/x/"), "certhub")
        self.assertEqual(module_of("coisa_nova"), "admin")

    def test_events_get_module_and_filter_works(self):
        record_event(self.admin, "group_created", "G1")
        record_event(None, "certificate_created", "c1")
        r = self.client.get("/manage/audit/?module=certhub")
        self.assertEqual([e.action for e in r.context["page"]], ["certificate_created"])
        r = self.client.get("/manage/audit/?module=admin")
        self.assertIn("group_created", [e.action for e in r.context["page"]])
        self.assertEqual(r.context["page"][0].module_name, "Administração")

    def test_filters_by_user_action_and_dates(self):
        record_event(self.admin, "certificate_created", "c1")
        record_event(make_user("outro"), "certificate_deleted", "c2")
        self.assertEqual(len(self.client.get("/manage/audit/?user=outro").context["page"]), 1)
        self.assertEqual(len(self.client.get("/manage/audit/?action=certificate_created").context["page"]), 1)
        hoje = datetime.date.today().isoformat()
        self.assertEqual(len(self.client.get(f"/manage/audit/?module=certhub&from={hoje}&to={hoje}").context["page"]), 2)
        self.assertEqual(len(self.client.get("/manage/audit/?module=certhub&from=2999-01-01").context["page"]), 0)
        self.assertEqual(self.client.get("/manage/audit/?from=lixo").status_code, 200)

    def test_summary_per_module(self):
        record_event(self.admin, "certificate_created", "c1")
        record_event(self.admin, "certificate_created", "c2")
        r = self.client.get("/manage/audit/?view=summary")
        row = next(s for s in r.context["summary"] if s["key"] == "certhub")
        self.assertEqual((row["n"], row["name"], row["top"][0]["username"]), (2, "CertHub", "adm"))

    def test_export_csv_and_json_respect_filter_and_are_audited(self):
        record_event(self.admin, "certificate_created", "=cmd|calc")
        record_event(self.admin, "user_created", "u")
        r = self.client.get("/manage/audit/export.csv?module=certhub")
        text = r.content.decode("utf-8-sig")
        self.assertIn("certificate_created", text)
        self.assertNotIn("user_created", text)
        self.assertIn("'=cmd|calc", text)  # sem injeção de fórmulas
        r = self.client.get("/manage/audit/export.json?module=admin")
        self.assertIn("user_created", [e["action"] for e in json.loads(r.content)])
        self.assertNotIn("certificate_created", [e["action"] for e in json.loads(r.content)])
        self.assertTrue(AuditEvent.objects.filter(action="audit_exported").exists())
        self.assertEqual(self.client.get("/manage/audit/export.xml").status_code, 404)

    def test_export_needs_permission(self):
        self.client.force_login(make_user("x", "access_certhub"))
        self.assertEqual(self.client.get("/manage/audit/export.csv").status_code, 403)


class SigningAuditTests(TestCase):
    def setUp(self):
        s = SiteSettings.load()
        s.verify_after_sign = False
        s.save()
        self.cert = SigningCertificate.objects.create(
            name="c", thumbprint="AB" * 20, subject="CN=x", not_before=timezone.now(),
            not_after=timezone.now() + datetime.timedelta(days=30))
        self.client.force_login(make_user("dev", "access_certhub", "can_sign"))

    def post(self):
        return self.client.post("/certhub/sign/", {"file": SimpleUploadedFile("a.dll", b"MZ"), "certificate": self.cert.pk})

    def test_signing_is_audited(self):
        ok = mock.Mock(returncode=0, stdout="", stderr="")
        with mock.patch("signing.signer.subprocess.run", return_value=ok):
            self.post()
        e = AuditEvent.objects.get(action="file_signed")
        self.assertEqual((e.module, e.username, e.target), ("certhub", "dev", "a.dll"))

    def test_failed_signing_is_audited(self):
        with mock.patch("signing.service.signer.sign_file", side_effect=SigningError("boom")):
            self.post()
        e = AuditEvent.objects.get(action="file_sign_failed")
        self.assertIn("boom", e.detail)

    def test_rejected_upload_is_audited(self):
        r = self.client.post("/certhub/sign/", {"file": SimpleUploadedFile("a.txt", b"x"), "certificate": self.cert.pk})
        e = AuditEvent.objects.get(action="file_sign_rejected")
        self.assertEqual((e.module, e.username, e.target), ("certhub", "dev", "a.txt"))
        self.assertIn("Extensão", e.detail)
