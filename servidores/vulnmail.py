"""Aviso por e-mail de uma vulnerabilidade: só resumo e ligação ao InfraHub (a lista de máquinas vulneráveis nunca vai
no e-mail). Só envia para endereços dos domínios permitidos, verificado outra vez no momento do envio."""
import re

from django.core.exceptions import ValidationError
from django.core.validators import validate_email
from django.urls import reverse
from django.utils.html import escape

from portal import notify
from portal.models import NotificationSettings

from . import versions
from .models import VulnEmailLog, VulnRecipient, VulnSettings

_BAD_CHARS = re.compile(r"[\s,;<>()\[\]\\\"]")


def clean_email(value: str) -> str:
    """Um único endereço, simples. Levanta ValidationError se não for."""
    value = (value or "").strip().lower()
    if not value or _BAD_CHARS.search(value) or value.count("@") != 1:
        raise ValidationError("Indique um único endereço de e-mail.")
    validate_email(value)
    return value


def domain_allowed(email: str, domains: list[str] | None = None) -> bool:
    """Domínio EXATO (depois do único «@»): «a@bca.cv.outlook.com» não passa em «bca.cv»."""
    domains = VulnSettings.load().domains if domains is None else domains
    try:
        email = clean_email(email)
    except ValidationError:
        return False
    return email.rsplit("@", 1)[1] in domains


def usable_recipients() -> tuple[list[str], list[str]]:
    """(a quem se envia, ativos que ficam de fora por o domínio já não ser permitido)."""
    domains = VulnSettings.load().domains
    ok, blocked = [], []
    for r in VulnRecipient.objects.filter(is_active=True):
        (ok if domain_allowed(r.email, domains) else blocked).append(r.email)
    return ok, blocked


def build_message(vuln, summary: dict, base_url: str = ""):
    title = " ".join(vuln.title.split())
    subject = f"[InfraHub] Vulnerabilidade {vuln.get_severity_display().lower()}: {title}"[:200]
    link = ""
    if base_url.startswith(("https://", "http://")):
        link = base_url.rstrip("/") + reverse("servidores:vuln", args=[vuln.pk])
    lines = [
        f"Vulnerabilidade: {title}", f"Gravidade: {vuln.get_severity_display()}",
        f"Programa(s): {', '.join(vuln.name_list)}", f"Versões afetadas: {vuln.versions_label}",
    ]
    if vuln.reference:
        lines.append(f"Referência: {vuln.reference}")
    lines += ["", f"Servidores afetados: {summary['servers']}", f"PCs afetados: {summary['pcs']}"]
    if summary["other"]:
        lines.append(f"Computadores de tipo desconhecido: {summary['other']}")
    lines.append(f"Versão não comparável (a rever): {summary['unknown']}")
    lines += ["", f"Ver os computadores no InfraHub (requer início de sessão): {link}" if link
              else "A lista de computadores está no InfraHub (requer início de sessão).",
              "", "Esta mensagem não inclui nomes de computadores. — InfraHub"]
    text = "\n".join(lines)
    rows = "".join(f'<tr><td style="padding:4px 10px;color:#64748b">{escape(k)}</td><td style="padding:4px 10px">{escape(str(v))}</td></tr>'
                   for k, v in [("Gravidade", vuln.get_severity_display()), ("Programa(s)", ", ".join(vuln.name_list)),
                                ("Versões afetadas", vuln.versions_label), ("Servidores afetados", summary["servers"]),
                                ("PCs afetados", summary["pcs"]), ("Versão não comparável", summary["unknown"])])
    html = (f'<div style="font-family:Segoe UI,Arial,sans-serif;color:#0f172a"><h2 style="font-size:16px">{escape(title)}</h2>'
            f'<table style="border-collapse:collapse;font-size:14px">{rows}</table>'
            + (f'<p><a href="{escape(link)}">Ver os computadores no InfraHub</a> (requer início de sessão)</p>' if link else "")
            + '<p style="color:#64748b;font-size:12px">Esta mensagem não inclui nomes de computadores. — InfraHub</p></div>')
    return subject, text, html


def _log(vuln, title, user, recipients, ok, error):
    VulnEmailLog.objects.create(vulnerability=vuln, title=title[:200], sent_by=(user or "")[:150],
                                recipients=", ".join(recipients), ok=ok, error=error[:500])


def send_vulnerability(vuln, user_label: str = "") -> tuple[bool, str, list[str]]:
    """Envia o resumo aos destinatários ativos permitidos. Devolve (ok, erro, destinatários)."""
    recipients, blocked = usable_recipients()
    if not recipients:
        err = ("Nenhum destinatário ativo com domínio permitido." if not blocked
               else "Os destinatários ativos não têm domínio permitido.")
        _log(vuln, vuln.title, user_label, [], False, err)
        return False, err, []
    rows = versions.matches(vuln)
    cfg = NotificationSettings.load()
    subject, text, html = build_message(vuln, versions.summary(rows), cfg.base_url)
    try:
        notify.deliver(cfg, subject, text, html, recipients)
        ok, err = True, ""
    except notify.SendError as exc:
        ok, err = False, str(exc)
    _log(vuln, vuln.title, user_label, recipients, ok, err)
    if ok:  # estes computadores já foram avisados: o envio automático só volta a avisar por computadores novos
        vuln.notified_servers = sorted({p.server_id for p, _ in rows})
        vuln.save(update_fields=["notified_servers"])
    return ok, err, recipients


def build_resolved_message(vuln, base_url: str = ""):
    title = " ".join(vuln.title.split())
    subject = f"[InfraHub] Vulnerabilidade resolvida: {title}"[:200]
    link = ""
    if base_url.startswith(("https://", "http://")):
        link = base_url.rstrip("/") + reverse("servidores:vuln", args=[vuln.pk])
    text = (f"Vulnerabilidade resolvida: {title}\n\nJá não há computadores afetados "
            f"({', '.join(vuln.name_list)}; versões afetadas: {vuln.versions_label}).\n"
            + (f"\nVer no InfraHub (requer início de sessão): {link}\n" if link else "") + "\n— InfraHub")
    html = (f'<div style="font-family:Segoe UI,Arial,sans-serif;color:#0f172a"><h2 style="font-size:16px">Resolvida: {escape(title)}</h2>'
            f'<p>Já não há computadores afetados ({escape(", ".join(vuln.name_list))}; versões afetadas: {escape(vuln.versions_label)}).</p>'
            + (f'<p><a href="{escape(link)}">Ver no InfraHub</a> (requer início de sessão)</p>' if link else "")
            + '<p style="color:#64748b;font-size:12px">— InfraHub</p></div>')
    return subject, text, html


def send_resolved(vuln) -> tuple[bool, str, list[str]]:
    recipients, _ = usable_recipients()
    if not recipients:
        return False, "Nenhum destinatário ativo com domínio permitido.", []
    cfg = NotificationSettings.load()
    subject, text, html = build_resolved_message(vuln, cfg.base_url)
    try:
        notify.deliver(cfg, subject, text, html, recipients)
        ok, err = True, ""
    except notify.SendError as exc:
        ok, err = False, str(exc)
    _log(vuln, f"Resolvida: {vuln.title}", "automático", recipients, ok, err)
    return ok, err, recipients


def send_test(user_label: str = "") -> tuple[bool, str, list[str]]:
    recipients, _ = usable_recipients()
    if not recipients:
        return False, "Nenhum destinatário ativo com domínio permitido.", []
    text = "Se recebeu esta mensagem, os avisos de vulnerabilidades do InfraHub estão a funcionar."
    try:
        notify.deliver(NotificationSettings.load(), "[InfraHub] E-mail de teste (vulnerabilidades)", text,
                       f'<p style="font-family:Segoe UI,Arial,sans-serif">{escape(text)}</p>', recipients)
        return True, "", recipients
    except notify.SendError as exc:
        return False, str(exc), recipients
