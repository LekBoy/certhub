"""Regras de vulnerabilidade e lista de computadores afetados."""

from django.contrib import messages
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_POST
from django.utils import timezone

from portal.audit import audit
from portal.csvutil import csv_response
from portal.pagination import paginate
from portal.permissions import perm_required

from .. import versions
from ..forms import VulnerabilityForm
from ..models import Vulnerability, KINDS
from ._common import MODULE, VIEW_VULN, MANAGE_VULN, _last_contact


@perm_required(VIEW_VULN)
def vuln_list(request):
    items = []
    for v in Vulnerability.objects.all():
        v.counts = versions.summary(versions.matches(v))
        v.total = v.counts["servers"] + v.counts["pcs"] + v.counts["other"] + v.counts["unknown"]
        items.append(v)
    return render(request, "servidores/vulns.html", {"items": items})


def _vuln_rows(request, vuln):
    """Instalações afetadas, com filtro por tipo e por estado (afetada / versão não comparável)."""
    kind = request.GET.get("kind", "")
    state = request.GET.get("state", "")
    rows = versions.matches(vuln)
    if kind in dict(KINDS):
        rows = [(p, st) for p, st in rows if p.server.kind == kind]
    if state in (versions.AFFECTED, versions.UNKNOWN):
        rows = [(p, st) for p, st in rows if st == state]
    return rows, {"kind": kind, "state": state}


@perm_required(VIEW_VULN)
def vuln_detail(request, pk):
    vuln = get_object_or_404(Vulnerability, pk=pk)
    rows, f = _vuln_rows(request, vuln)
    page, keep = paginate(request, rows, per_page=50)
    summary = versions.summary(versions.matches(vuln))
    return render(request, "servidores/vuln_detail.html", {
        "vuln": vuln, "page": page, "keep": keep, "filters": f, "kinds": KINDS, "summary": summary,
        "fixed": not any(summary.values()), "emails": vuln.emails.all()[:5]})


@perm_required(VIEW_VULN)
def vuln_export(request, pk):
    vuln = get_object_or_404(Vulnerability, pk=pk)
    matches, _ = _vuln_rows(request, vuln)
    rows = (
        (vuln.title, p.server.name, p.server.kind_label, p.server.ip_address or "", p.name, p.version,
         "Afetado" if state == versions.AFFECTED else "Versão não comparável",
         timezone.localtime(p.first_seen).strftime("%Y-%m-%d"), _last_contact(p.server))
        for p, state in matches)
    header = ["Vulnerabilidade", "Computador", "Tipo", "IP", "Programa", "Versão instalada", "Estado", "Instalado desde",
              "Último contacto"]
    return csv_response(f"vulnerabilidade-{vuln.pk}.csv", header, rows)


@perm_required(MANAGE_VULN)
def vuln_add(request):
    form = VulnerabilityForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        vuln = form.save(commit=False)
        vuln.created_by = request.user
        vuln.save()
        audit(request, "vulnerability_added", vuln.title, f"{vuln.severity}; {vuln.versions_label}", module=MODULE)
        messages.success(request, "Vulnerabilidade declarada.")
        return redirect("servidores:vuln", pk=vuln.pk)
    return render(request, "servidores/vuln_form.html", {"form": form, "vuln": None})


@perm_required(MANAGE_VULN)
def vuln_edit(request, pk):
    vuln = get_object_or_404(Vulnerability, pk=pk)
    form = VulnerabilityForm(request.POST or None, instance=vuln)
    if request.method == "POST" and form.is_valid():
        vuln = form.save()
        audit(request, "vulnerability_edited", vuln.title, f"{vuln.severity}; {vuln.versions_label}", module=MODULE)
        messages.success(request, "Vulnerabilidade atualizada.")
        return redirect("servidores:vuln", pk=vuln.pk)
    return render(request, "servidores/vuln_form.html", {"form": form, "vuln": vuln})


@perm_required(MANAGE_VULN)
@require_POST
def vuln_delete(request, pk):
    vuln = get_object_or_404(Vulnerability, pk=pk)
    title = vuln.title
    vuln.delete()
    audit(request, "vulnerability_deleted", title, "", module=MODULE)
    messages.success(request, "Vulnerabilidade apagada.")
    return redirect("servidores:vulns")
