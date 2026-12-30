"""Módulo «Computadores» (chave interna `servidores`, endereço /servidores/): estado do agente de monitorização e inventário de software por servidor."""
from portal import modules
from portal.modules import Module, NavItem

SERVIDORES = Module(
    key="servidores",
    name="Computadores",
    description="Servidores e PCs: estado do agente de monitorização e software instalado.",
    icon="archive",
    url_prefix="/servidores/",
    home_url_name="servidores:list",
    access_perm="servidores.access_servidores",
    nav=[NavItem("Lista de computadores", "servidores:list", "archive", "servidores.view_server"),
         NavItem("Programas", "servidores:programs", "search", "servidores.view_server"),
         NavItem("Vulnerabilidades", "servidores:vulns", "shield", "servidores.view_vulnerabilities")],
    # «Importar lista» e «Adicionar servidor» são botões da lista, não itens do menu
    permission_groups=[
        ("Servidores", [
            ("servidores.view_server", "Ver servidores", "Lista de servidores, estado do agente e programas instalados."),
            ("servidores.manage_servers", "Gerir servidores e tokens", "Importar a lista de servidores e gerir o token dos relatórios."),
        ]),
        ("Vulnerabilidades", [
            ("servidores.view_vulnerabilities", "Ver vulnerabilidades", "Regras declaradas e lista de computadores afetados."),
            ("servidores.manage_vulnerabilities", "Gerir vulnerabilidades", "Declarar, editar e apagar regras de vulnerabilidade."),
        ]),
    ],
)


def register_all():
    modules.register(SERVIDORES)
