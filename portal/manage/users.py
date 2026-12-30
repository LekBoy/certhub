"""Utilizadores: lista, criar, editar, repor palavra-passe, desbloquear e apagar."""

from django.contrib import messages
from django.contrib.auth.models import Group, User
from django.db import transaction
from django.db.models import Count, Exists, OuterRef, Q
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_POST

from signing.models import SigningToken

from ..audit import audit
from ..forms import UserForm
from ..models import UserProfile
from .. import lockout, mfa
from ..pagination import paginate
from ..permissions import perm_required

from ._common import Lockout, _check_not_locked_out, LOCKOUT_MSG, _temp_password, _can_edit_user


@perm_required("portal.manage_users")
def users(request):
    qs = User.objects.prefetch_related("groups").annotate(
        n_signed=Count("signing_requests"),
        is_locked=Exists(UserProfile.objects.filter(user=OuterRef("pk"), locked_at__isnull=False)),
        has_mfa=Exists(UserProfile.objects.filter(user=OuterRef("pk"), mfa_enabled=True)))
    q = request.GET.get("q", "").strip()
    status = request.GET.get("status", "")
    group = request.GET.get("group", "")
    if q:
        qs = qs.filter(Q(username__icontains=q) | Q(first_name__icontains=q) | Q(last_name__icontains=q)
                       | Q(email__icontains=q))
    if status == "active":
        qs = qs.filter(is_active=True)
    elif status == "inactive":
        qs = qs.filter(is_active=False)
    if group.isdigit():
        qs = qs.filter(groups__pk=int(group))
    page, keep = paginate(request, qs.order_by("username"))
    return render(request, "portal/users.html", {
        "page": page, "q": q, "status": status, "group": group, "groups": Group.objects.all(), "keep": keep,
    })


@perm_required("portal.manage_users")
def user_create(request):
    form = UserForm(request.POST or None, actor=request.user)
    if request.method == "POST" and form.is_valid():
        with transaction.atomic():
            user = form.save()
            raw = _temp_password(user)
        audit(request, "user_created", user.username,
              f"grupos: {', '.join(g.name for g in user.groups.all()) or '—'}")
        return render(request, "portal/user_credentials.html", {"target": user, "temp_password": raw, "created": True})
    return render(request, "portal/user_form.html", {"form": form, "target": None})


@perm_required("portal.manage_users")
def user_edit(request, pk):
    target = get_object_or_404(User, pk=pk)
    if not _can_edit_user(request.user, target):
        messages.error(request, "Só um superadministrador pode alterar outro superadministrador.")
        return redirect("portal:users")
    form = UserForm(request.POST or None, instance=target, actor=request.user)
    if request.method == "POST" and form.is_valid():
        if target.pk == request.user.pk and not form.cleaned_data["is_active"]:
            form.add_error("is_active", "Não pode desativar a sua própria conta.")
        else:
            try:
                with transaction.atomic():
                    before = ", ".join(sorted(g.name for g in target.groups.all()))
                    form.save()
                    _check_not_locked_out()
                after = ", ".join(sorted(g.name for g in target.groups.all()))
                audit(request, "user_updated", target.username,
                      f"grupos: {before or '—'} → {after or '—'}; ativo: {target.is_active}")
                messages.success(request, f"Utilizador «{target.username}» atualizado.")
                return redirect("portal:users")
            except Lockout:
                form = UserForm(request.POST, instance=User.objects.get(pk=pk), actor=request.user)
                messages.error(request, LOCKOUT_MSG)
    return render(request, "portal/user_form.html", {
        "form": form, "target": target,
        "tokens": SigningToken.objects.filter(user=target).order_by("-created_at")[:5],
        "n_signed": target.signing_requests.count(), "locked": lockout.is_locked(target),
        "has_mfa": mfa.has_mfa(target),
    })


@perm_required("portal.manage_users")
@require_POST
def users_force_password_change(request):
    """Obriga todos os outros utilizadores a trocar a palavra-passe no próximo acesso (o administrador que a pede fica de fora)."""
    others = User.objects.exclude(pk=request.user.pk)
    with transaction.atomic():
        have = set(UserProfile.objects.filter(user__in=others).values_list("user_id", flat=True))
        UserProfile.objects.bulk_create([UserProfile(user=u, must_change_password=True)
                                         for u in others.exclude(pk__in=have)])
        UserProfile.objects.filter(user__in=others).update(must_change_password=True)
    n = others.count()
    audit(request, "password_change_forced", "todos os utilizadores", f"{n} utilizador(es)")
    messages.success(request, f"{n} utilizador(es) terão de trocar a palavra-passe no próximo acesso.")
    return redirect("portal:users")


@perm_required("portal.manage_users")
@require_POST
def user_unlock(request, pk):
    target = get_object_or_404(User, pk=pk)
    if not _can_edit_user(request.user, target):
        messages.error(request, "Só um superadministrador pode alterar outro superadministrador.")
        return redirect("portal:users")
    if lockout.unlock(target):
        audit(request, "account_unlocked", target.username)
        messages.success(request, f"Conta «{target.username}» desbloqueada.")
    return redirect("portal:user_edit", pk=pk)


@perm_required("portal.manage_users")
@require_POST
def user_reset_password(request, pk):
    target = get_object_or_404(User, pk=pk)
    if not _can_edit_user(request.user, target):
        messages.error(request, "Só um superadministrador pode alterar outro superadministrador.")
        return redirect("portal:users")
    raw = _temp_password(target)
    audit(request, "password_reset", target.username)
    if lockout.unlock(target):
        audit(request, "account_unlocked", target.username, "ao repor a palavra-passe")
    return render(request, "portal/user_credentials.html", {"target": target, "temp_password": raw, "created": False})


@perm_required("portal.manage_users")
@require_POST
def user_delete(request, pk):
    target = get_object_or_404(User, pk=pk)
    if target.pk == request.user.pk:
        messages.error(request, "Não pode apagar a sua própria conta.")
    elif not _can_edit_user(request.user, target):
        messages.error(request, "Só um superadministrador pode apagar outro superadministrador.")
    elif target.signing_requests.exists():
        messages.error(request, "Este utilizador tem histórico de assinaturas e não pode ser apagado. Desative a conta.")
    else:
        try:
            with transaction.atomic():
                name = target.username
                target.delete()
                _check_not_locked_out()
            audit(request, "user_deleted", name)
            messages.success(request, f"Utilizador «{name}» apagado.")
        except Lockout:
            messages.error(request, LOCKOUT_MSG)
    return redirect("portal:users")
