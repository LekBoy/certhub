import datetime

from django.contrib.auth.models import Group, User
from django.test import RequestFactory, TestCase
from django.utils import timezone

from inventory.models import CertificateUsage, InventoryCertificate
from signing.models import SigningCertificate, SigningToken

from .models import AuditEvent, NotificationLog
from .pagination import paginate
from .tests_modules import make_user


class PaginateHelperTests(TestCase):
    def test_keeps_filters_but_not_page(self):
        req = RequestFactory().get("/x/?q=ab&status=&group=2&page=3&group=5")
        page, keep = paginate(req, list(range(100)), 10)
        self.assertEqual(page.number, 3)
        self.assertEqual(keep, "q=ab&group=2&group=5")

    def test_bad_page_does_not_crash(self):
        page, _ = paginate(RequestFactory().get("/x/?page=zzz"), list(range(100)), 10)
        self.assertEqual(page.number, 1)
        page, _ = paginate(RequestFactory().get("/x/?page=999"), list(range(100)), 10)
        self.assertEqual(page.number, 10)


class ListingsArePaginatedTests(TestCase):
    """Cada listagem parte-se em páginas e mostra o total."""

    def setUp(self):
        self.root = User.objects.create_superuser("root", password="x")
        self.client.force_login(self.root)
        now = timezone.now()
        for i in range(31):
            User.objects.create_user(f"user{i:02d}", password="x")
            Group.objects.create(name=f"grupo{i:02d}")
            AuditEvent.objects.create(username="root", action="certificate_created", module="certhub", target=f"c{i}")
            NotificationLog.objects.create(item_name=f"n{i}", ok=True)
            SigningCertificate.objects.create(
                name=f"cert{i:02d}", thumbprint=f"{i:040d}", subject="CN=x", not_before=now,
                not_after=now + datetime.timedelta(days=30 + i))
            t = SigningToken(user=self.root, name=f"tok{i:02d}")
            t.set_new_token()
            t.save()
        for i in range(31):
            c = InventoryCertificate.objects.create(
                name=f"inv{i:02d}", subject="CN=x", issuer="CN=y", serial_number=str(i), sha1=f"{i:040d}",
                sha256=f"{i:064d}", not_before=now, not_after=now + datetime.timedelta(days=100 + i))
            if i == 0:
                self.inv = c
        for i in range(13):
            CertificateUsage.objects.create(certificate=self.inv, hostname=f"srv{i:02d}")

    def check(self, url, key, first_page_size, total, param="page"):
        r = self.client.get(url)
        self.assertEqual(r.status_code, 200, url)
        page = r.context[key]
        self.assertEqual(len(page), first_page_size, url)
        self.assertEqual(page.paginator.count, total, url)
        self.assertTrue(page.has_next(), url)
        sep = "&" if "?" in url else "?"
        last = self.client.get(f"{url}{sep}{param}={page.paginator.num_pages}").context[key]
        self.assertFalse(last.has_next(), url)
        self.assertContains(r, "Seguinte")
        self.assertContains(r, f"{param}=2")
        return r

    def test_users(self):
        self.check("/manage/users/", "page", 25, 32)

    def test_groups(self):
        r = self.check("/manage/groups/", "page", 25, Group.objects.count())
        self.assertEqual(len(r.context["rows"]), 25)

    def test_groups_filter_is_kept_in_links(self):
        r = self.client.get("/manage/groups/?q=grupo")
        self.assertContains(r, "q=grupo&page=2")

    def test_audit(self):
        self.check("/manage/audit/", "page", 30, AuditEvent.objects.count())

    def test_all_tokens(self):
        self.check("/certhub/tokens/all/", "page", 25, 31)

    def test_own_tokens(self):
        self.check("/certhub/tokens/", "page", 10, 31)

    def test_certificates(self):
        r = self.check("/certhub/certificates/", "page", 25, 31)
        self.assertTrue(hasattr(r.context["page"][0], "me_sign"))  # permissões por certificado continuam a ser calculadas

    def test_inventory(self):
        r = self.check("/certhub/inventory/", "page", 25, 31)
        self.assertEqual(r.context["stats"]["total"], 31)  # os totais são do inventário todo, não da página

    def test_inventory_filter_kept_and_export_unpaginated(self):
        r = self.client.get("/certhub/inventory/?q=inv")
        self.assertContains(r, "q=inv&page=2")
        export = self.client.get("/certhub/inventory/export.csv?q=inv")
        self.assertEqual(len(export.content.decode("utf-8-sig").strip().splitlines()), 32)  # cabeçalho + 31

    def test_inventory_usages(self):
        r = self.client.get(f"/certhub/inventory/{self.inv.pk}/")
        self.assertEqual(len(r.context["usages"]), 10)
        r = self.client.get(f"/certhub/inventory/{self.inv.pk}/?up=2")
        self.assertEqual(len(r.context["usages"]), 3)

    def test_history(self):
        from signing.models import SigningRequest

        cert = SigningCertificate.objects.first()
        for i in range(21):
            SigningRequest.objects.create(user=self.root, certificate=cert, filename=f"f{i}.dll", size=1,
                                          sha256_original="a" * 64, status="ok")
        self.check("/certhub/history/", "page", 20, 21)

    def test_notification_log(self):
        r = self.client.get("/manage/notifications/")
        self.assertEqual(len(r.context["log"]), 15)
        self.assertContains(r, "lp=2")
        self.assertEqual(len(self.client.get("/manage/notifications/?lp=3").context["log"]), 1)
