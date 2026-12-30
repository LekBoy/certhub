"""Registo de auditoria e exportação."""
import datetime
import json

from django.db.models import Count, Max, Q
from django.http import Http404, HttpResponse
from django.shortcuts import render


from ..audit import audit
from ..csvutil import csv_response
from ..models import AuditEvent
from .. import presentation
from ..pagination import paginate
from ..permissions import perm_required



def _audit_module_names():
    return presentation.display_names()


def _audit_filtered(request):
    qs = AuditEvent.objects.all()
    f = {k: request.GET.get(k, "").strip() for k in ("q", "module", "user", "action", "from", "to")}
    if f["q"]:
        qs = qs.filter(Q(username__icontains=f["q"]) | Q(action__icontains=f["q"]) | Q(target__icontains=f["q"])
                       | Q(detail__icontains=f["q"]))
    if f["module"]:
        qs = qs.filter(module=f["module"])
    if f["user"]:
        qs = qs.filter(username=f["user"])
    if f["action"]:
        qs = qs.filter(action=f["action"])
    for key, lookup in (("from", "created_at__date__gte"), ("to", "created_at__date__lte")):
        if f[key]:
            try:
                qs = qs.filter(**{lookup: datetime.date.fromisoformat(f[key])})
            except ValueError:
                f[key] = ""
    return qs, f


@perm_required("portal.view_audit")
def audit_log(request):
    qs, f = _audit_filtered(request)
    names = _audit_module_names()
    page, keep = paginate(request, qs, 30)
    for e in page:
        e.module_name = names.get(e.module, e.module or "—")
    summary = []
    if request.GET.get("view") == "summary":
        for row in AuditEvent.objects.values("module").annotate(n=Count("id"), last=Max("created_at")).order_by("-n"):
            top = list(AuditEvent.objects.filter(module=row["module"]).exclude(username="").values("username")
                       .annotate(n=Count("id")).order_by("-n")[:3])
            summary.append({"key": row["module"], "name": names.get(row["module"], row["module"] or "—"),
                            "n": row["n"], "last": row["last"], "top": top})
    return render(request, "portal/audit.html", {
        "page": page, "f": f, "keep": keep, "summary": summary, "view": request.GET.get("view", ""),
        "module_choices": sorted(names.items(), key=lambda kv: kv[1]),
        "action_choices": AuditEvent.objects.order_by().values_list("action", flat=True).distinct().order_by("action"),
        "users": AuditEvent.objects.exclude(username="").order_by().values_list("username", flat=True).distinct().order_by("username"),
    })


@perm_required("portal.view_audit")
def audit_export(request, fmt):
    if fmt not in ("csv", "json"):
        raise Http404
    qs, _ = _audit_filtered(request)
    names = _audit_module_names()
    rows = qs[:50000]
    audit(request, "audit_exported", fmt.upper(), f"{min(qs.count(), 50000)} evento(s)", module="admin")
    if fmt == "json":
        data = [{"time": e.created_at.isoformat(), "module": e.module, "module_name": names.get(e.module, e.module),
                 "user": e.username, "action": e.action, "target": e.target, "detail": e.detail,
                 "ip": e.ip_address} for e in rows]
        resp = HttpResponse(json.dumps(data, ensure_ascii=False, indent=1), content_type="application/json")
        resp["Content-Disposition"] = 'attachment; filename="auditoria.json"'
        return resp
    csv_rows = ((e.created_at.strftime("%Y-%m-%d %H:%M:%S"), names.get(e.module, e.module), e.username, e.action,
                 e.target, e.detail, e.ip_address or "") for e in rows)
    return csv_response("auditoria.csv", ["data", "módulo", "utilizador", "ação", "alvo", "detalhe", "ip"], csv_rows)
