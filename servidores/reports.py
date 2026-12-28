"""Validação e gravação de um relatório de servidor."""
import json

from django.db import transaction
from django.utils import timezone

from .models import InstalledProgram, ProgramChange, Server

MAX_BODY = 2 * 1024 * 1024
MAX_PROGRAMS = 5000


class InvalidReport(Exception):
    pass


def _s(value, limit):
    return str(value if value is not None else "").strip()[:limit]


def parse(body: bytes) -> dict:
    if len(body) > MAX_BODY:
        raise InvalidReport("relatório demasiado grande")
    try:
        data = json.loads(body)
    except (ValueError, UnicodeDecodeError):
        raise InvalidReport("JSON inválido")
    if not isinstance(data, dict):
        raise InvalidReport("JSON inválido")
    hostname = _s(data.get("hostname"), 255).lower()
    if not hostname:
        raise InvalidReport("falta 'hostname'")
    agent = data.get("agent") if isinstance(data.get("agent"), dict) else {}
    programs = data.get("programs")
    if not isinstance(programs, list) or not programs or len(programs) > MAX_PROGRAMS:
        # lista vazia = falha de leitura no servidor; aceitá-la marcaria todos os programas como removidos
        raise InvalidReport("'programs' inválido ou vazio")
    clean = {}
    for p in programs:
        if not isinstance(p, dict) or not _s(p.get("name"), 255):
            continue
        scope = "user" if p.get("scope") == "user" else "machine"
        name = _s(p.get("name"), 255)
        clean[(name.lower(), scope)] = {
            "name": name, "scope": scope, "version": _s(p.get("version"), 128),
            "publisher": _s(p.get("publisher"), 255), "install_date": _s(p.get("install_date"), 32),
        }
    return {
        "hostname": hostname, "os": _s(data.get("os"), 255),
        "agent_installed": bool(agent.get("installed")), "agent_version": _s(agent.get("version"), 64),
        "agent_running": bool(agent.get("running")), "has_iis": bool(data.get("has_iis")),
        "programs": clean,
    }


@transaction.atomic
def apply(server: Server, report: dict, ip) -> dict:
    """Grava o relatório. A 1.ª recolha é a base: não gera mudanças. Devolve contagens."""
    now = timezone.now()
    baseline = server.last_report is None
    existing = {(p.name.lower(), p.scope): p for p in server.programs.all()}
    counts = {"installed": 0, "removed": 0, "updated": 0}
    for key, item in report["programs"].items():
        prog = existing.get(key)
        if prog is None:
            InstalledProgram.objects.create(server=server, last_seen=now, **item)
            kind, old = ProgramChange.Kind.INSTALLED, ""
        else:
            kind = old = None
            if prog.removed_at is not None:
                kind, old = ProgramChange.Kind.INSTALLED, ""
            elif prog.version != item["version"]:
                kind, old = ProgramChange.Kind.UPDATED, prog.version
            prog.version, prog.publisher, prog.install_date = item["version"], item["publisher"], item["install_date"]
            prog.last_seen, prog.removed_at = now, None
            prog.save()
        if kind and not baseline:
            ProgramChange.objects.create(server=server, name=item["name"], kind=kind, old_version=old or "",
                                         new_version=item["version"], at=now)
            counts[kind] += 1
    for key, prog in existing.items():
        if key not in report["programs"] and prog.removed_at is None:
            prog.removed_at = now
            prog.save(update_fields=["removed_at"])
            if not baseline:
                ProgramChange.objects.create(server=server, name=prog.name, kind=ProgramChange.Kind.REMOVED,
                                             old_version=prog.version, at=now)
                counts["removed"] += 1
    server.last_report, server.last_ip = now, ip
    server.os = report["os"] or server.os
    for f in ("agent_installed", "agent_version", "agent_running", "has_iis"):
        setattr(server, f, report[f])
    server.save()
    return counts
