"""Módulo Servidores: estado do agente de monitorização e inventário de software por servidor."""
from portal import modules
from portal.modules import Module, NavItem

SERVIDORES = Module(
    key="servidores",
    name="Servidores",
    description="Servidores com agente de monitorização e software instalado.",
    icon="archive",
    url_prefix="/servidores/",
    home_url_name="servidores:list",
    access_perm="servidores.access_servidores",
    nav=[NavItem("Servidores", "servidores:list", "archive", "servidores.view_server"),
         NavItem("Adicionar servidor", "servidores:add", "archive", "servidores.manage_servers"),
         NavItem("Importar lista", "servidores:import", "archive", "servidores.manage_servers")],
    permission_groups=[
        ("Servidores", [
            ("servidores.view_server", "Ver servidores", "Lista de servidores, estado do agente e programas instalados."),
            ("servidores.manage_servers", "Gerir servidores e tokens", "Importar a lista de servidores e gerir o token dos relatórios."),
        ]),
    ],
)


def register_all():
    modules.register(SERVIDORES)
