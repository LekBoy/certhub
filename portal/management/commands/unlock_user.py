from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand, CommandError

from portal import lockout
from portal.audit import record_event


class Command(BaseCommand):
    help = "Desbloqueia uma conta bloqueada por tentativas de login falhadas (emergência: ex. o único administrador ficou bloqueado)."

    def add_arguments(self, parser):
        parser.add_argument("username")

    def handle(self, *args, username, **options):
        user = get_user_model().objects.filter(username=username).first()
        if user is None:
            raise CommandError(f"O utilizador «{username}» não existe.")
        if lockout.unlock(user):
            record_event(user, "account_unlocked", user.username, "pelo comando unlock_user, no servidor", module="admin")
            self.stdout.write(f"Conta «{username}» desbloqueada.")
        else:
            self.stdout.write(f"A conta «{username}» não estava bloqueada.")
