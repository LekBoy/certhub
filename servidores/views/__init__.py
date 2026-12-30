"""Páginas do módulo Computadores, por assunto."""
from .api import report_api
from .computers import server_add, server_detail, server_import, server_list, server_programs_export
from .programs import program_detail, program_export, program_search
from .vulnerabilities import vuln_add, vuln_delete, vuln_detail, vuln_edit, vuln_export, vuln_list
from .recipients import vuln_domains, vuln_recipient_delete, vuln_recipient_toggle, vuln_recipients, vuln_send, vuln_test_email

__all__ = [
    "program_detail",
    "program_export",
    "program_search",
    "report_api",
    "server_add",
    "server_detail",
    "server_import",
    "server_list",
    "server_programs_export",
    "vuln_add",
    "vuln_delete",
    "vuln_detail",
    "vuln_domains",
    "vuln_edit",
    "vuln_export",
    "vuln_list",
    "vuln_recipient_delete",
    "vuln_recipient_toggle",
    "vuln_recipients",
    "vuln_send",
    "vuln_test_email",
]
