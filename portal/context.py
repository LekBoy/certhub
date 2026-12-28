from django.conf import settings
from django.urls import reverse

from . import modules, presentation
from .icons import ICONS

PLATFORM_ADMIN_NAV = [
    ("Utilizadores", "portal:users", "users", "portal.manage_users"),
    ("Grupos", "portal:groups", "shield", "portal.manage_groups"),
    ("Módulos", "portal:modules", "puzzle", "portal.manage_modules"),
    ("Segurança", "portal:security", "lock", "portal.manage_users"),
    ("Notificações", "portal:notifications", "mail", "portal.manage_notifications"),
    ("Auditoria", "portal:audit", "list", "portal.view_audit"),
]
ADMIN_KEY = presentation.ADMIN_KEY
ADMIN_PREFIX = "/manage/"  # a Administração é um «mundo» próprio, como um módulo


def admin_items(user) -> list[dict]:
    items = [{"label": label, "url": reverse(url_name), "icon": ICONS[icon], "active": False}
             for label, url_name, icon, perm in PLATFORM_ADMIN_NAV if user.has_perm(perm)]
    if user.is_superuser and settings.DJANGO_ADMIN_ENABLED:
        items.append({"label": "Admin técnico", "url": reverse("admin:index"), "icon": ICONS["cog"], "active": False})
    return items


def nav_entries(user) -> list[dict]:
    """Os «mundos» a que o utilizador pode entrar: os módulos com acesso e, se tiver permissões, a Administração.
    Alimentam a página inicial (cartões) e o seletor de módulo. Nome, imagem e ordem vêm de `presentation`."""
    pres = presentation.presentation()
    accessible = {m.key: m for m in modules.accessible_modules(user)}
    items = admin_items(user)
    entries = []
    for key in presentation.order(pres):
        p = pres[key]
        if key == ADMIN_KEY and items:
            entries.append({"key": key, "kind": "admin", "name": p["name"], "icon": ICONS["cog"], "image": p["image"],
                            "url": items[0]["url"]})
        elif key in accessible:
            m = accessible[key]
            entries.append({"key": key, "kind": "module", "name": p["name"], "icon": ICONS[m.icon], "image": p["image"],
                            "url": reverse(m.home_url_name)})
    return entries


def _mark_active(items: list[dict], path: str, home_url: str | None = None):
    """Marca o item ativo: o de endereço mais específico (o «Início» só quando o endereço é exatamente o seu)."""
    candidates = [i for i in items if i["url"] != home_url and path.startswith(i["url"])]
    if candidates:
        max(candidates, key=lambda i: len(i["url"]))["active"] = True
    elif home_url and path == home_url:
        next(i for i in items if i["url"] == home_url)["active"] = True


def navigation(request):
    """Contexto de todas as páginas: os mundos disponíveis (`nav_entries`) e o mundo ativo (`nav_world`), com o seu menu.
    Fora de um módulo ou da Administração (página inicial, conta) não há menu lateral."""
    user = getattr(request, "user", None)
    if user is None or not user.is_authenticated:
        return {}
    path = request.path
    entries = nav_entries(user)
    world = None

    module = modules.module_for_path(path)
    if module and any(e["key"] == module.key for e in entries):
        entry = next(e for e in entries if e["key"] == module.key)
        home = {"label": "Início", "url": entry["url"], "icon": ICONS["home"], "active": False}
        items, merged = [home], False
        for it in module.nav:
            if it.perm and not user.has_perm(it.perm):
                continue
            url = reverse(it.url_name)
            if url == home["url"]:  # o item é a própria página inicial do módulo: não duplicar com «Início»
                home.update(label=it.label, icon=ICONS[it.icon])
                merged = True
                continue
            items.append({"label": it.label, "url": url, "icon": ICONS[it.icon], "active": False})
        _mark_active(items, path, None if merged else home["url"])  # fundido: fica ativo em todas as suas páginas
        world = {"key": module.key, "name": entry["name"], "image": entry["image"], "icon": entry["icon"], "items": items}
    elif path.startswith(ADMIN_PREFIX):
        entry = next((e for e in entries if e["key"] == ADMIN_KEY), None)
        if entry:
            items = admin_items(user)
            _mark_active(items, path)
            world = {"key": ADMIN_KEY, "name": entry["name"], "image": entry["image"], "icon": entry["icon"], "items": items}

    for e in entries:
        e["current"] = bool(world and e["key"] == world["key"])
    return {"nav_entries": entries, "nav_world": world}
