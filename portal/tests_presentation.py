import io

from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase
from PIL import Image

from . import presentation
from .models import AuditEvent, ModuleState
from .tests_modules import make_user


def img_bytes(fmt="PNG", size=(800, 500), color=(200, 30, 30)):
    buf = io.BytesIO()
    Image.new("RGB", size, color).save(buf, fmt)
    return buf.getvalue()


def upload(data, name="x.png"):
    return SimpleUploadedFile(name, data)


class PresentationTests(TestCase):
    def setUp(self):
        self.admin = make_user("adm", "manage_modules", "manage_users", "access_certhub")
        self.client.force_login(self.admin)

    def entries(self):
        return [(e["key"], e["name"]) for e in self.client.get("/").context["entries"]]

    def test_page_lists_admin_too(self):
        r = self.client.get("/manage/modules/")
        self.assertEqual([x["key"] for x in r.context["rows"]], ["certhub", "servidores", "admin"])

    def test_rename_shows_everywhere_and_can_be_reset(self):
        self.client.post("/manage/modules/certhub/rename/", {"name": "  Assinatura   de código "})
        self.assertEqual(self.entries()[0], ("certhub", "Assinatura de código"))
        self.assertEqual(self.client.get("/certhub/history/").context["nav_world"]["name"], "Assinatura de código")
        self.assertTrue(AuditEvent.objects.filter(action="module_renamed", module="admin").exists())
        self.client.post("/manage/modules/certhub/rename/", {"name": ""})
        self.assertEqual(self.entries()[0], ("certhub", "CertHub"))

    def test_rename_rejects_duplicates_and_cuts_length(self):
        r = self.client.post("/manage/modules/certhub/rename/", {"name": "administração"}, follow=True)
        self.assertContains(r, "Já existe um módulo com esse nome")
        self.assertEqual(self.entries()[0][1], "CertHub")
        self.client.post("/manage/modules/certhub/rename/", {"name": "x" * 100})
        self.assertEqual(len(ModuleState.objects.get(key="certhub").display_name), 40)

    def test_rename_html_is_escaped(self):
        self.client.post("/manage/modules/certhub/rename/", {"name": "<script>alert(1)</script>"})
        r = self.client.get("/", follow=True)
        self.assertNotContains(r, "<script>alert(1)</script>")

    def test_upload_valid_image_is_reencoded_and_served(self):
        r = self.client.post("/manage/modules/certhub/image/", {"image": upload(img_bytes("JPEG", (1600, 900)), "f.jpg")})
        self.assertEqual(r.status_code, 302)
        state = ModuleState.objects.get(key="certhub")
        self.assertIsNotNone(state.image_updated_at)
        img = self.client.get("/module-image/certhub/")
        self.assertEqual((img.status_code, img["Content-Type"], img["X-Content-Type-Options"]), (200, "image/webp", "nosniff"))
        out = Image.open(io.BytesIO(img.content))
        self.assertEqual((out.format, out.size), ("WEBP", (640, 400)))
        self.assertIn("/module-image/certhub/?v=", self.client.get("/").context["entries"][0]["image"])
        self.assertTrue(AuditEvent.objects.filter(action="module_image_changed").exists())

    def test_upload_rejections(self):
        bad = {
            "svg": upload(b"<svg xmlns='http://www.w3.org/2000/svg'><script>1</script></svg>", "a.svg"),
            "fake": upload(b"MZ\x90\x00 not an image", "a.png"),
            "gif": upload(img_bytes("GIF"), "a.gif"),
            "small": upload(img_bytes("PNG", (100, 60)), "a.png"),
            "big": upload(b"\x89PNG" + b"0" * (1024 * 1024 + 10), "a.png"),
        }
        for name, f in bad.items():
            self.client.post("/manage/modules/certhub/image/", {"image": f})
            self.assertFalse(ModuleState.objects.filter(key="certhub", image_updated_at__isnull=False).exists(), name)
        self.assertEqual(self.client.get("/module-image/certhub/").status_code, 404)

    def test_reset_image(self):
        self.client.post("/manage/modules/certhub/image/", {"image": upload(img_bytes())})
        self.client.post("/manage/modules/certhub/image/reset/")
        self.assertEqual(self.client.get("/module-image/certhub/").status_code, 404)
        self.assertIn("/static/img/modules/certhub.svg", self.client.get("/").context["entries"][0]["image"])

    def test_reorder(self):
        for _ in range(2):  # a ordem completa é certhub, servidores, admin (este utilizador não vê o do meio)
            self.client.post("/manage/modules/admin/move/up/")
        self.assertEqual([k for k, _ in self.entries()], ["admin", "certhub"])
        self.client.post("/manage/modules/admin/move/up/")  # já é o primeiro: não faz nada
        self.assertEqual([k for k, _ in self.entries()], ["admin", "certhub"])
        for _ in range(2):
            self.client.post("/manage/modules/admin/move/down/")
        self.assertEqual([k for k, _ in self.entries()], ["certhub", "admin"])
        self.assertEqual(self.client.post("/manage/modules/admin/move/sideways/").status_code, 404)

    def test_requires_permission_and_post(self):
        self.client.force_login(make_user("x", "access_certhub"))
        for url in ("rename/", "image/", "image/reset/", "move/up/"):
            self.assertEqual(self.client.post(f"/manage/modules/certhub/{url}").status_code, 403, url)
        self.client.force_login(self.admin)
        self.assertEqual(self.client.get("/manage/modules/certhub/rename/").status_code, 405)
        self.assertEqual(self.client.post("/manage/modules/nope/rename/", {"name": "x"}).status_code, 404)

    def test_image_endpoint_needs_login(self):
        self.client.post("/manage/modules/certhub/image/", {"image": upload(img_bytes())})
        self.client.logout()
        self.assertEqual(self.client.get("/module-image/certhub/").status_code, 302)

    def test_audit_uses_display_names(self):
        self.client.post("/manage/modules/certhub/rename/", {"name": "Assinatura"})
        self.assertEqual(presentation.display_names()["certhub"], "Assinatura")
