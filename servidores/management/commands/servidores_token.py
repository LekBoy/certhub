from django.core.management.base import BaseCommand

from servidores.models import ReportToken


class Command(BaseCommand):
    help = "Cria um token de relatórios (mostrado uma só vez) e desativa os anteriores."

    def add_arguments(self, parser):
        parser.add_argument("--dias", type=int, default=365)
        parser.add_argument("--manter", action="store_true", help="não desativar os tokens anteriores")

    def handle(self, *args, dias, manter, **opts):
        if not manter:
            ReportToken.objects.filter(is_active=True).update(is_active=False)
        token = ReportToken(name="Relatórios dos servidores")
        raw = token.set_new_token(dias)
        token.save()
        self.stdout.write(f"Token (guarde-o já, não volta a ser mostrado):\n{raw}")
