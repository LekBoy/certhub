"""Grupos e as suas permissões."""

from django.contrib import messages
from django.contrib.auth.models import Group
from django.db import transaction
from django.db.models import Count, Q
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_POST


from ..audit import audit
from ..forms import GroupForm
from .. import modules
from ..pagination import paginate
from ..permissions import PLATFORM_PERMISSION_GROUPS, perm_required

from ._common import Lockout, _check_not_locked_out, LOCKOUT_MSG


@perm_required("portal.manage_groups")
def groups(request):
    from ..forms import permission_labels

    labels = dict(permission_labels())
    q = request.GET.get("q", "").strip()
    qs = Group.objects.annotate(n_members=Count("user", distinct=True)).prefetch_related("permissions__content_type", "user_set")
    if q:
        qs = qs.filter(Q(name__icontains=q) | Q(user__username__icontains=q)).distinct()
    rows = []
    page, keep = paginate(request, qs.order_by("name"))
    for g in page:
        codes = [f"{p.content_type.app_label}.{p.codename}" for p in g.permissions.all()]
        accessible = [m for m in modules.all_modules() if m.access_perm in codes]
        inner = [labels[c] for c in codes if c in labels and not any(c == m.access_perm for m in modules.all_modules())]
        rows.append({
            "group": g, "modules": accessible, "permissions": sorted(inner),
            "members": sorted(u.username for u in g.user_set.all()),
        })
    return render(request, "portal/groups.html", {"rows": rows, "q": q, "page": page, "keep": keep})


def _permission_groups():
    """Grupos de opções para a lista de permissões: Plataforma e, por módulo, o acesso + as permissões."""
    out = [{"label": "Plataforma", "options": [
        {"value": code, "label": label, "desc": desc, "module": "", "access": False}
        for _, rows in PLATFORM_PERMISSION_GROUPS for code, label, desc in rows]}]
    for m in modules.all_modules():
        out.append({"label": f"{m.name} · Acesso", "options": [
            {"value": m.access_perm, "label": f"Acesso ao módulo {m.name}", "desc": m.description,
             "module": m.key, "access": True}]})
        for title, rows in m.permission_groups:
            out.append({"label": f"{m.name} · {title}", "options": [
                {"value": code, "label": label, "desc": desc, "module": m.key, "access": False}
                for code, label, desc in rows]})
    return out


def _split(groups, chosen):
    """Divide os grupos de opções em (disponíveis, escolhidas), mantendo a ordem original (data-order)."""
    available, picked, n = [], [], 0
    for gi, g in enumerate(groups):
        a_opts, c_opts = [], []
        for opt in g["options"]:
            opt = {**opt, "order": n}
            n += 1
            (c_opts if opt["value"] in chosen else a_opts).append(opt)
        if a_opts:
            available.append({"label": g["label"], "order": gi, "options": a_opts})
        if c_opts:
            picked.append({"label": g["label"], "order": gi, "options": c_opts})
    return available, picked


def _group_form_context(form, group):
    selected = {str(v) for v in (form["perms"].value() or [])}
    members = {str(v) for v in (form["members"].value() or [])}
    perm_available, perm_chosen = _split(_permission_groups(), selected)
    people = [{"label": "", "options": [
        {"value": str(u.pk), "label": u.username + (f" · {u.get_full_name()}" if u.get_full_name() else ""),
         "desc": u.email, "module": "", "access": False} for u in form.fields["members"].queryset]}]
    member_available, member_chosen = _split(people, members)
    return {
        "form": form, "group": group, "selected": selected,
        "perm_available": perm_available, "perm_chosen": perm_chosen,
        "member_available": member_available, "member_chosen": member_chosen,
        "n_perm_chosen": sum(len(g["options"]) for g in perm_chosen),
    }


@perm_required("portal.manage_groups")
def group_create(request):
    form = GroupForm(request.POST or None, actor=request.user)
    if request.method == "POST" and form.is_valid():
        group = form.save()
        audit(request, "group_created", group.name, f"permissões: {', '.join(sorted(form.cleaned_data['perms'])) or '—'}")
        messages.success(request, f"Grupo «{group.name}» criado.")
        return redirect("portal:groups")
    return render(request, "portal/group_form.html", _group_form_context(form, None))


@perm_required("portal.manage_groups")
def group_edit(request, pk):
    group = get_object_or_404(Group, pk=pk)
    form = GroupForm(request.POST or None, instance=group, actor=request.user)
    if request.method == "POST" and form.is_valid():
        try:
            with transaction.atomic():
                form.save()
                _check_not_locked_out()
            audit(request, "group_updated", group.name,
                  f"permissões: {', '.join(sorted(form.cleaned_data['perms'])) or '—'}; "
                  f"membros: {form.cleaned_data['members'].count()}")
            messages.success(request, f"Grupo «{group.name}» atualizado.")
            return redirect("portal:groups")
        except Lockout:
            messages.error(request, LOCKOUT_MSG)
            form = GroupForm(request.POST, instance=Group.objects.get(pk=pk), actor=request.user)
    return render(request, "portal/group_form.html", _group_form_context(form, group))


@perm_required("portal.manage_groups")
@require_POST
def group_delete(request, pk):
    group = get_object_or_404(Group, pk=pk)
    try:
        with transaction.atomic():
            name = group.name
            group.delete()
            _check_not_locked_out()
        audit(request, "group_deleted", name)
        messages.success(request, f"Grupo «{name}» apagado.")
    except Lockout:
        messages.error(request, LOCKOUT_MSG)
    return redirect("portal:groups")
