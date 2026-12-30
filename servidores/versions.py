"""Comparação de versões e cruzamento das regras de vulnerabilidade com o inventário.

Só se comparam versões «limpas» (números separados por pontos, ex.: 3.0.13). Qualquer outra coisa
(«2.0-beta», «8 Update 451», vazio) não se consegue comparar com segurança: a máquina aparece como
«versão não comparável» para revisão manual, nunca é ignorada em silêncio.
"""
import re

from django.db.models import Q

from .models import InstalledProgram

_CLEAN = re.compile(r"^[vV]?(\d+(?:\.\d+)*)$")
AFFECTED, UNKNOWN = "affected", "unknown"


def parse(version: str):
    m = _CLEAN.match((version or "").strip())
    return tuple(int(x) for x in m.group(1).split(".")) if m else None


def compare(a: tuple, b: tuple) -> int:
    n = max(len(a), len(b))
    a, b = a + (0,) * (n - len(a)), b + (0,) * (n - len(b))
    return (a > b) - (a < b)


def status_of(version: str, min_version: str, fixed_version: str):
    """AFFECTED, UNKNOWN (não comparável) ou None (versão fora do intervalo afetado)."""
    if not min_version and not fixed_version:
        return AFFECTED  # a regra abrange todas as versões
    v = parse(version)
    if v is None:
        return UNKNOWN
    if min_version and compare(v, parse(min_version)) < 0:
        return None
    if fixed_version and compare(v, parse(fixed_version)) >= 0:
        return None
    return AFFECTED


def matches(vuln):
    """Instalações atuais (em computadores ativos) afetadas ou por rever: lista de (instalação, estado)."""
    names = vuln.name_list
    if not names:
        return []
    query = Q()
    for n in names:
        query |= Q(name__icontains=n)
    programs = (InstalledProgram.objects.filter(query, removed_at__isnull=True, server__is_active=True)
                .select_related("server").order_by("server__name", "name"))
    rows = []
    for p in programs:
        st = status_of(p.version, vuln.min_version, vuln.fixed_version)
        if st:
            rows.append((p, st))
    return rows


def summary(rows) -> dict:
    """Contagem de computadores distintos por tipo e por estado."""
    out = {"servers": set(), "pcs": set(), "unknown": set(), "other": set()}
    for p, st in rows:
        if st == UNKNOWN:
            out["unknown"].add(p.server_id)
        elif p.server.kind == "server":
            out["servers"].add(p.server_id)
        elif p.server.kind == "pc":
            out["pcs"].add(p.server_id)
        else:
            out["other"].add(p.server_id)
    return {k: len(v) for k, v in out.items()}
