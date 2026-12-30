"""Módulos: ligar, desligar, renomear, imagem e ordem."""

from django.contrib import messages
from django.contrib.auth.models import Group
from django.http import Http404
from django.shortcuts import redirect, render
from django.utils import timezone
from django.views.decorators.http import require_POST


from ..audit import audit
from .. import modules, presentation
from ..permissions import perm_required



@perm_required("portal.manage_modules")
def modules_page(request):
    from django.contrib.auth import get_user_model

    active_users = list(get_user_model().objects.filter(is_active=True))
    pres = presentation.presentation()
    keys = presentation.order(pres)
    rows = []
    for i, key in enumerate(keys):
        m = modules.get(key)
        row = {"key": key, "p": pres[key], "module": m, "first": i == 0, "last": i == len(keys) - 1}
        if m:
            row.update({
                "enabled": modules.is_enabled(m),
                "n_users": sum(modules.user_can_access(u, m) for u in active_users),
                "groups": Group.objects.filter(permissions__codename=m.access_perm.split(".")[1]).order_by("name"),
            })
        rows.append(row)
    return render(request, "portal/modules.html", {"rows": rows, "max_name": presentation.MAX_NAME})


def _state(key):
    from ..models import ModuleState

    if key not in presentation.default_keys():
        raise Http404
    return ModuleState.objects.get_or_create(key=key)[0]


@perm_required("portal.manage_modules")
@require_POST
def module_rename(request, key):
    state = _state(key)
    try:
        name = presentation.clean_name(request.POST.get("name", ""), key)
    except ValueError as exc:
        messages.error(request, str(exc))
        return redirect("portal:modules")
    old = presentation.presentation()[key]["name"]
    state.display_name = name
    state.save(update_fields=["display_name", "updated_at"])
    new = presentation.presentation()[key]["name"]
    if new != old:
        audit(request, "module_renamed", key, f"«{old}» → «{new}»", module="admin")
        messages.success(request, f"Nome alterado para «{new}».")
    return redirect("portal:modules")


@perm_required("portal.manage_modules")
@require_POST
def module_image_set(request, key):
    state = _state(key)
    uploaded = request.FILES.get("image")
    if not uploaded:
        messages.error(request, "Escolha um ficheiro de imagem.")
        return redirect("portal:modules")
    try:
        data = presentation.process_image(uploaded)
    except presentation.ImageError as exc:
        messages.error(request, str(exc))
        return redirect("portal:modules")
    state.image_data = data
    state.image_updated_at = timezone.now()
    state.save(update_fields=["image_data", "image_updated_at", "updated_at"])
    audit(request, "module_image_changed", key, f"{uploaded.name[:80]} ({len(data) // 1024} KB)", module="admin")
    messages.success(request, "Imagem alterada.")
    return redirect("portal:modules")


@perm_required("portal.manage_modules")
@require_POST
def module_image_reset(request, key):
    state = _state(key)
    if state.image_updated_at:
        state.image_data, state.image_updated_at = None, None
        state.save(update_fields=["image_data", "image_updated_at", "updated_at"])
        audit(request, "module_image_reset", key, module="admin")
        messages.success(request, "Imagem original reposta.")
    return redirect("portal:modules")


@perm_required("portal.manage_modules")
@require_POST
def module_move(request, key, direction):
    from ..models import ModuleState

    if direction not in ("up", "down"):
        raise Http404
    _state(key)
    keys = presentation.order()
    i = keys.index(key)
    j = i - 1 if direction == "up" else i + 1
    if 0 <= j < len(keys):
        keys[i], keys[j] = keys[j], keys[i]
        for pos, k in enumerate(keys):
            st, _ = ModuleState.objects.get_or_create(key=k)
            if st.position != pos:
                st.position = pos
                st.save(update_fields=["position", "updated_at"])
        audit(request, "module_moved", key, "para cima" if direction == "up" else "para baixo", module="admin")
    return redirect("portal:modules")


@perm_required("portal.manage_modules")
@require_POST
def module_toggle(request, key):
    from ..models import ModuleState

    module = modules.get(key)
    if module is None:
        raise Http404
    state, _ = ModuleState.objects.get_or_create(key=key)
    state.enabled = not state.enabled
    state.save()
    audit(request, "module_enabled" if state.enabled else "module_disabled", module.name)
    messages.success(request, f"Módulo «{module.name}» {'ligado' if state.enabled else 'desligado'}.")
    return redirect("portal:modules")
