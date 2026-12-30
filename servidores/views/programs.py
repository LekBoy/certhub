"""Pesquisa de programas instalados."""

from django.db.models import Count, Min, Q
from django.db.models.functions import Lower
from django.shortcuts import redirect, render

from portal.csvutil import csv_response
from portal.pagination import paginate
from portal.permissions import perm_required

from ..models import InstalledProgram, Server, KINDS, kind_filter
from ._common import VIEW, _last_contact


def _active_programs():
    """Programas instalados agora, em servidores ativos."""
    return InstalledProgram.objects.filter(removed_at__isnull=True, server__is_active=True)


@perm_required(VIEW)
def program_search(request):
    """Um programa por linha (nome sem distinguir maiúsculas): quantos servidores o têm e que versões existem."""
    q = request.GET.get("q", "").strip()
    kind = request.GET.get("kind", "")
    qs = _active_programs()
    if kind in dict(KINDS):
        qs = qs.filter(kind_filter(kind, "server__"))
    if q:
        qs = qs.filter(Q(name__icontains=q) | Q(publisher__icontains=q))
    groups = (qs.annotate(key=Lower("name")).values("key")
              .annotate(label=Min("name"), publisher=Min("publisher"), n_servers=Count("server", distinct=True))
              .order_by("-n_servers", "key"))
    page, keep = paginate(request, groups, per_page=50)
    keys = [g["key"] for g in page]
    versions = {}
    for row in (qs.annotate(key=Lower("name")).filter(key__in=keys).values("key", "version")
                .annotate(n=Count("server", distinct=True)).order_by("key", "version")):
        versions.setdefault(row["key"], []).append((row["version"] or "—", row["n"]))
    for g in page:
        v = versions.get(g["key"], [])
        g["versions"], g["more_versions"] = v[:6], max(len(v) - 6, 0)
    return render(request, "servidores/programs.html", {
        "page": page, "keep": keep, "q": q, "kind": kind, "kinds": KINDS, "n_servers": Server.objects.filter(is_active=True).count(),
        "n_programs": InstalledProgram.objects.filter(removed_at__isnull=True, server__is_active=True).count()})


def _program_rows(request):
    key = request.GET.get("name", "").strip().lower()
    version = request.GET.get("v", "").strip()
    scope = request.GET.get("scope", "")
    kind = request.GET.get("kind", "")
    qs = _active_programs().annotate(key=Lower("name")).filter(key=key).select_related("server")
    if kind in dict(KINDS):
        qs = qs.filter(kind_filter(kind, "server__"))
    all_versions = (qs.values("version").annotate(n=Count("server", distinct=True)).order_by("version"))
    if version == "—":
        qs = qs.filter(version="")
    elif version:
        qs = qs.filter(version__istartswith=version)
    if scope in InstalledProgram.Scope.values:
        qs = qs.filter(scope=scope)
    return key, qs.order_by("server__name"), list(all_versions), {"name": key, "v": version, "scope": scope, "kind": kind}


@perm_required(VIEW)
def program_detail(request):
    key, qs, versions, f = _program_rows(request)
    if not key:
        return redirect("servidores:programs")
    first = _active_programs().annotate(key=Lower("name")).filter(key=key).order_by("name").first()
    if first is None:
        return render(request, "servidores/program_detail.html", {"label": key, "filters": f, "page": None})
    page, keep = paginate(request, qs, per_page=50)
    return render(request, "servidores/program_detail.html", {
        "label": first.name, "publisher": first.publisher, "filters": f, "page": page, "keep": keep, "kinds": KINDS,
        "versions": [(v["version"] or "—", v["n"]) for v in versions]})


@perm_required(VIEW)
def program_export(request):
    _, installs, _, _ = _program_rows(request)
    rows = (
        (p.name, p.server.name, p.server.kind_label, p.server.ip_address or "", p.version, p.publisher, p.install_date,
         p.get_scope_display(), _last_contact(p.server))
        for p in installs)
    header = ["Programa", "Servidor", "Tipo", "IP", "Versão", "Fabricante", "Data de instalação", "Âmbito",
              "Último contacto do servidor"]
    return csv_response("programa-servidores.csv", header, rows)
