"""Envio automático (1x por dia) dos avisos de vulnerabilidades e resolução automática.

Regras, por vulnerabilidade:
- Há computadores afetados (ou por rever) que ainda não foram incluídos num aviso -> envia o resumo.
  No máximo um resumo por vulnerabilidade em cada 20 horas, mesmo que o comando corra mais vezes.
- Já não há nenhum computador afetado -> fica «resolvida» (só quando todos os afetados reportaram e estão limpos:
  um computador sem contacto continua a contar, porque não se sabe se ainda está vulnerável).
  Se tinha havido aviso, envia uma mensagem curta de resolução.
- Voltam a aparecer afetados numa resolvida -> reabre e volta a avisar.
- Um computador que ficou limpo sai da lista dos «já avisados», para voltar a ser avisado se for reinfetado.
"""
from datetime import timedelta

from django.utils import timezone

from . import versions, vulnmail
from .models import VulnEmailLog, Vulnerability

MIN_HOURS_BETWEEN = 20


def run(dry_run: bool = False, now=None) -> list[str]:
    """Devolve uma linha por cada coisa que fez (ou faria, com `dry_run`)."""
    now = now or timezone.now()
    recipients, _ = vulnmail.usable_recipients()
    lines = []
    for vuln in Vulnerability.objects.all():
        affected = {p.server_id for p, _ in versions.matches(vuln)}
        if affected:
            lines += _handle_affected(vuln, affected, recipients, now, dry_run)
        else:
            lines += _handle_clean(vuln, recipients, now, dry_run)
    return lines


def _save(vuln, dry_run, **fields):
    for name, value in fields.items():
        setattr(vuln, name, value)
    if not dry_run:
        vuln.save(update_fields=list(fields))


def _handle_clean(vuln, recipients, now, dry_run) -> list[str]:
    """Sem computadores afetados: marca como resolvida (uma só vez) e avisa se antes tinha havido aviso."""
    if vuln.resolved_at is not None:
        return []
    if not dry_run and vuln.notified_servers and vuln.auto_notify and recipients:
        vulnmail.send_resolved(vuln)
    _save(vuln, dry_run, resolved_at=now, notified_servers=[])
    return [f"{vuln.title}: resolvida (sem computadores afetados)."]


def _handle_affected(vuln, affected, recipients, now, dry_run) -> list[str]:
    lines = []
    notified = set(vuln.notified_servers)
    if vuln.resolved_at is not None:
        lines.append(f"{vuln.title}: reaberta (voltou a haver computadores afetados).")
        _save(vuln, dry_run, resolved_at=None, notified_servers=[])
        notified = set()
    still_affected = notified & affected
    if still_affected != notified:
        _save(vuln, dry_run, notified_servers=sorted(still_affected))

    new = affected - still_affected
    if not new or not vuln.auto_notify:
        return lines
    if not recipients:
        return lines + [f"{vuln.title}: {len(new)} computador(es) por avisar, mas não há destinatários permitidos."]
    since = now - timedelta(hours=MIN_HOURS_BETWEEN)
    if VulnEmailLog.objects.filter(vulnerability=vuln, ok=True, at__gte=since).exists():
        return lines + [f"{vuln.title}: já foi enviado um resumo nas últimas {MIN_HOURS_BETWEEN} horas; fica para a próxima."]
    if dry_run:
        return lines + [f"{vuln.title}: enviaria o resumo ({len(new)} computador(es) novo(s))."]
    ok, error, _ = vulnmail.send_vulnerability(vuln, "automático")
    return lines + [f"{vuln.title}: resumo enviado." if ok else f"{vuln.title}: FALHOU ({error})."]
