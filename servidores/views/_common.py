"""Constantes e funções usadas por várias páginas de computadores."""
from django.utils import timezone

MODULE = "servidores"
VIEW = "servidores.view_server"
VIEW_VULN = "servidores.view_vulnerabilities"
MANAGE_VULN = "servidores.manage_vulnerabilities"
RECENT_DAYS = 30


def _last_contact(server) -> str:
    return timezone.localtime(server.last_report).strftime("%Y-%m-%d %H:%M") if server.last_report else ""
