import csv

from django.core.management.base import BaseCommand, CommandError

from servidores.models import Server


class Command(BaseCommand):
    help = "Importa servidores de um CSV (colunas Name, OperatingSystem, IPv4Address; do Get-ADComputer)."

    def add_arguments(self, parser):
        parser.add_argument("csv_file")

    def handle(self, *args, csv_file, **opts):
        try:
            f = open(csv_file, newline="", encoding="utf-8-sig")
        except OSError as exc:
            raise CommandError(str(exc))
        created = updated = 0
        with f:
            for row in csv.DictReader(f):
                name = (row.get("Name") or "").strip().lower()
                if not name:
                    continue
                ip = (row.get("IPv4Address") or "").strip() or None
                _, new = Server.objects.update_or_create(
                    name=name, defaults={"os": (row.get("OperatingSystem") or "").strip()[:255], "ip_address": ip})
                created += new
                updated += not new
        self.stdout.write(f"{created} criados, {updated} atualizados.")
