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
    now = now or timezone.now()
    out = []
    recipients, _ = vulnmail.usable_recipients()
    for vuln in Vulnerability.objects.all():
        current = {p.server_id for p, _ in versions.matches(vuln)}
        notified = set(vuln.notified_servers)
        if not current:
            if vuln.resolved_at is None:
                out.append(f"{vuln.title}: resolvida (sem computadores afetados).")
                if not dry_run:
                    if notified and vuln.auto_notify and recipients:
                        vulnmail.send_resolved(vuln)
                    vuln.resolved_at = now
                    vuln.notified_servers = []
                    vuln.save(update_fields=["resolved_at", "notified_servers"])
            continue
        if vuln.resolved_at is not None:
            out.append(f"{vuln.title}: reaberta (voltou a haver computadores afetados).")
            if not dry_run:
                vuln.resolved_at = None
                vuln.notified_servers = []
                vuln.save(update_fields=["resolved_at", "notified_servers"])
            notified = set()
        pruned = notified & current
        if pruned != notified and not dry_run:
            vuln.notified_servers = sorted(pruned)
            vuln.save(update_fields=["notified_servers"])
        new = current - pruned
        if not new or not vuln.auto_notify:
            continue
        if not recipients:
            out.append(f"{vuln.title}: {len(new)} computador(es) por avisar, mas não há destinatários permitidos.")
            continue
        recent = VulnEmailLog.objects.filter(vulnerability=vuln, ok=True, at__gte=now - timedelta(hours=MIN_HOURS_BETWEEN)).exists()
        if recent:
            out.append(f"{vuln.title}: já foi enviado um resumo nas últimas {MIN_HOURS_BETWEEN} horas; fica para a próxima.")
            continue
        if dry_run:
            out.append(f"{vuln.title}: enviaria o resumo ({len(new)} computador(es) novo(s)).")
            continue
        ok, err, _ = vulnmail.send_vulnerability(vuln, "automático")
        out.append(f"{vuln.title}: resumo enviado." if ok else f"{vuln.title}: FALHOU ({err}).")
    return out
