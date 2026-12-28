"""Importação da lista de servidores (CSV do Get-ADComputer). Usada pelo ecrã e pelo comando."""
import csv
import io
import ipaddress
import re

from .models import Server

MAX_BYTES = 1024 * 1024
MAX_ROWS = 5000
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,254}$")


class ImportError_(Exception):
    pass


def decode(raw: bytes) -> str:
    if len(raw) > MAX_BYTES:
        raise ImportError_("O ficheiro é demasiado grande (máximo 1 MB).")
    for enc in ("utf-8-sig", "utf-16", "cp1252"):
        try:
            return raw.decode(enc)
        except UnicodeError:
            continue
    raise ImportError_("Não foi possível ler o ficheiro (codificação).")


def import_csv(text: str) -> dict:
    """Cria ou atualiza os servidores. Devolve {created, updated, skipped: [(linha, motivo)]}."""
    sample = text[:2048]
    delimiter = ";" if sample.count(";") > sample.count(",") else ","
    reader = csv.DictReader(io.StringIO(text), delimiter=delimiter)
    headers = {(h or "").strip().lower(): h for h in (reader.fieldnames or [])}
    if "name" not in headers:
        raise ImportError_("O CSV tem de ter a coluna «Name» (como no Get-ADComputer).")
    col = lambda key: headers.get(key)  # noqa: E731
    result = {"created": 0, "updated": 0, "skipped": []}
    seen = set()
    for n, row in enumerate(reader, start=2):
        if n - 1 > MAX_ROWS:
            raise ImportError_(f"Demasiadas linhas (máximo {MAX_ROWS}).")
        name = (row.get(col("name")) or "").strip().lower()
        if not name:
            continue
        if not NAME_RE.match(name):
            result["skipped"].append((n, f"nome inválido: {name[:40]}"))
            continue
        if name in seen:
            result["skipped"].append((n, f"repetido: {name}"))
            continue
        seen.add(name)
        ip = (row.get(col("ipv4address")) or "").strip() or None
        if ip:
            try:
                ip = str(ipaddress.ip_address(ip))
            except ValueError:
                result["skipped"].append((n, f"IP inválido para {name}: {ip[:40]}"))
                continue
        os_name = (row.get(col("operatingsystem")) or "").strip()[:255]
        _, created = Server.objects.update_or_create(name=name, defaults={"os": os_name, "ip_address": ip, "is_active": True})
        result["created" if created else "updated"] += 1
    return result
