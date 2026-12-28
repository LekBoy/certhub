from django.core.management.base import BaseCommand, CommandError

from servidores import importer


class Command(BaseCommand):
    help = "Importa servidores de um CSV (colunas Name, OperatingSystem, IPv4Address). Também há o ecrã Importar."

    def add_arguments(self, parser):
        parser.add_argument("csv_file")

    def handle(self, *args, csv_file, **opts):
        try:
            with open(csv_file, "rb") as f:
                result = importer.import_csv(importer.decode(f.read()))
        except (OSError, importer.ImportError_) as exc:
            raise CommandError(str(exc))
        self.stdout.write(f"{result['created']} criados, {result['updated']} atualizados, {len(result['skipped'])} ignorados.")
