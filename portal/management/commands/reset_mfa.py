from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand, CommandError

from portal import mfa
from portal.audit import record_event


class Command(BaseCommand):
    help = "Remove o MFA de uma conta (emergência: ex. o único administrador perdeu o telemóvel e os códigos de recuperação)."

    def add_arguments(self, parser):
        parser.add_argument("username")

    def handle(self, *args, username, **options):
        user = get_user_model().objects.filter(username=username).first()
        if user is None:
            raise CommandError(f"O utilizador «{username}» não existe.")
        if mfa.disable(user):
            record_event(user, "mfa_reset", user.username, "pelo comando reset_mfa, no servidor", module="admin")
            self.stdout.write(f"MFA de «{username}» removido.")
        else:
            self.stdout.write(f"A conta «{username}» não tinha MFA.")
