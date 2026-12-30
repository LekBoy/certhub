"""Destinatários dos avisos de vulnerabilidades e envio de e-mails."""

from django.contrib import messages
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_POST

from portal.audit import audit
from portal.permissions import perm_required

from .. import vulnmail
from ..forms import DomainsForm, RecipientForm
from ..models import VulnEmailLog, VulnRecipient, VulnSettings, Vulnerability
from ._common import MODULE, MANAGE_VULN


@perm_required(MANAGE_VULN)
def vuln_recipients(request):
    form = RecipientForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        r = form.save(commit=False)
        r.created_by = request.user
        r.save()
        audit(request, "vulnerability_recipient_added", r.email, "", module=MODULE)
        messages.success(request, "Destinatário adicionado.")
        return redirect("servidores:vuln_recipients")
    settings_ = VulnSettings.load()
    ok, blocked = vulnmail.usable_recipients()
    return render(request, "servidores/vuln_recipients.html", {
        "form": form, "recipients": VulnRecipient.objects.all(), "domains_form": DomainsForm(instance=settings_),
        "domains": settings_.domains, "blocked": blocked, "n_ok": len(ok), "logs": VulnEmailLog.objects.all()[:10]})


@perm_required(MANAGE_VULN)
@require_POST
def vuln_domains(request):
    form = DomainsForm(request.POST, instance=VulnSettings.load())
    if form.is_valid():
        form.save()
        audit(request, "vulnerability_domains_changed", "domínios permitidos", form.cleaned_data["allowed_domains"].replace("\n", ", "), module=MODULE)
        messages.success(request, "Domínios permitidos guardados.")
    else:
        messages.error(request, " ".join(e for errs in form.errors.values() for e in errs))
    return redirect("servidores:vuln_recipients")


@perm_required(MANAGE_VULN)
@require_POST
def vuln_recipient_toggle(request, pk):
    r = get_object_or_404(VulnRecipient, pk=pk)
    r.is_active = not r.is_active
    r.save(update_fields=["is_active"])
    audit(request, "vulnerability_recipient_changed", r.email, "ativo" if r.is_active else "desativado", module=MODULE)
    return redirect("servidores:vuln_recipients")


@perm_required(MANAGE_VULN)
@require_POST
def vuln_recipient_delete(request, pk):
    r = get_object_or_404(VulnRecipient, pk=pk)
    email = r.email
    r.delete()
    audit(request, "vulnerability_recipient_deleted", email, "", module=MODULE)
    return redirect("servidores:vuln_recipients")


@perm_required(MANAGE_VULN)
@require_POST
def vuln_send(request, pk):
    vuln = get_object_or_404(Vulnerability, pk=pk)
    ok, err, recipients = vulnmail.send_vulnerability(vuln, request.user.username)
    audit(request, "vulnerability_email_sent" if ok else "vulnerability_email_failed", vuln.title,
          f"{len(recipients)} destinatário(s)" + (f"; {err}" if err else ""), module=MODULE)
    if ok:
        messages.success(request, f"Resumo enviado a {len(recipients)} destinatário(s).")
    else:
        messages.error(request, f"Não foi enviado: {err}")
    return redirect("servidores:vuln", pk=vuln.pk)


@perm_required(MANAGE_VULN)
@require_POST
def vuln_test_email(request):
    ok, err, recipients = vulnmail.send_test(request.user.username)
    audit(request, "vulnerability_test_email", "teste", f"{len(recipients)} destinatário(s)" + (f"; {err}" if err else ""), module=MODULE)
    if ok:
        messages.success(request, f"E-mail de teste enviado a {len(recipients)} destinatário(s).")
    else:
        messages.error(request, f"Não foi enviado: {err}")
    return redirect("servidores:vuln_recipients")
