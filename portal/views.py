import datetime
from datetime import timedelta

from django.contrib import messages
from django.contrib.auth.decorators import login_required, permission_required
from django.core.exceptions import PermissionDenied
from django.db.models import Q
from django.http import Http404
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.http import require_POST

from signing.models import SigningCertificate, SigningRequest, SigningToken, SiteSettings

from . import modules
from .audit import audit
from .context import nav_entries
from .pagination import paginate


def _visible_requests(user):
    """Quem tem «ver o histórico de todos» vê tudo; os restantes só os seus pedidos."""
    qs = SigningRequest.objects.select_related("user", "certificate")
    return qs if user.has_perm("portal.view_all_history") else qs.filter(user=user)


@login_required
def dashboard(request):
    """Página inicial: um cartão por módulo a que o utilizador tem acesso (e a Administração, se tiver permissões).
    Quem só tem um destino entra logo nele."""
    entries = nav_entries(request.user)
    if len(entries) == 1:
        return redirect(entries[0]["url"])
    return render(request, "portal/home.html", {"entries": entries})


@login_required
def module_home(request, key):
    """Página inicial de um módulo (a sua visão geral): o bloco do painel que o módulo declara."""
    module = modules.get(key)
    if module is None:
        raise Http404
    if not modules.user_can_access(request.user, module):
        raise PermissionDenied
    widgets = []
    if module.dashboard and module.dashboard_template:
        widgets.append({"module": module, "template": module.dashboard_template, "d": module.dashboard(request)})
    return render(request, "portal/module_home.html", {"module": module, "widgets": widgets})


@login_required
def certificates(request):
    page, keep = paginate(request, SigningCertificate.objects.order_by("not_after"))
    can_sign = request.user.has_perm("signing.can_sign")
    for c in page:  # o que ESTE utilizador pode fazer com cada certificado
        c.me_sign = can_sign and c.usable_by(request.user)
        c.me_download = c.can_download(request.user)
    return render(request, "portal/certificates.html", {"certificates": page, "page": page, "keep": keep})


@login_required
def history(request):
    qs = _visible_requests(request.user)
    status = request.GET.get("status", "")
    q = request.GET.get("q", "").strip()
    if status in SigningRequest.Status.values:
        qs = qs.filter(status=status)
    if q:
        qs = qs.filter(Q(filename__icontains=q) | Q(sha256_original__startswith=q.lower())
                       | Q(sha256_signed__startswith=q.lower()) | Q(user__username__icontains=q))
    page, keep = paginate(request, qs, 20)
    return render(request, "portal/history.html", {
        "page": page, "status": status, "q": q, "keep": keep,
        "all_users": request.user.has_perm("portal.view_all_history"),
    })


MAX_TOKEN_DAYS = 730


def _token_expiry(value: str):
    """Data opcional (AAAA-MM-DD) → (fim desse dia, None); vazio → (None, None); inválida → (None, erro)."""
    value = value.strip()
    if not value:
        return None, None
    try:
        day = datetime.date.fromisoformat(value)
    except ValueError:
        return None, "Data de expiração inválida."
    today = timezone.localdate()
    if day <= today:
        return None, "A data de expiração tem de ser futura."
    if (day - today).days > MAX_TOKEN_DAYS:
        return None, f"A data de expiração não pode passar de {MAX_TOKEN_DAYS} dias."
    return timezone.make_aware(datetime.datetime.combine(day, datetime.time(23, 59, 59))), None


@login_required
@permission_required("signing.can_sign", raise_exception=True)
def tokens(request):
    raw = None
    new_expires = None
    site = SiteSettings.load()
    if request.method == "POST":
        name = request.POST.get("name", "").strip()[:255]
        if not name:
            messages.error(request, "Indique uma descrição para o token (ex.: pipeline PAD).")
        else:
            expires_at, error = _token_expiry(request.POST.get("expires", ""))
            if error:
                messages.error(request, error)
            else:
                token = SigningToken(user=request.user, name=name)
                raw = token.set_new_token(site.token_valid_days, expires_at)
                token.save()
                new_expires = token.expires_at
                audit(request, "token_created", f"{name} ({request.user.username}), expira {token.expires_at:%d/%m/%Y}")
    page, keep = paginate(request, SigningToken.objects.filter(user=request.user).order_by("-created_at"), 10)
    return render(request, "portal/tokens.html", {
        "tokens": page, "page": page, "keep": keep,
        "raw_token": raw, "new_expires": new_expires, "api_url": request.build_absolute_uri(reverse("api_sign")),
        "valid_days": site.token_valid_days,
        "min_date": timezone.localdate() + timedelta(days=1),
        "max_date": timezone.localdate() + timedelta(days=MAX_TOKEN_DAYS),
        "usable_certs": SigningCertificate.usable_for(request.user),
    })


@login_required
@require_POST
def revoke_token(request, pk):
    token = get_object_or_404(SigningToken, pk=pk, user=request.user)
    token.is_active = False
    token.save(update_fields=["is_active"])
    audit(request, "token_revoked", f"{token.name} ({request.user.username})")
    messages.success(request, f"Token «{token.name}» revogado.")
    return redirect("portal:tokens")


@login_required
def module_image(request, key):
    """Imagem personalizada de um módulo (guardada na base de dados). Qualquer utilizador autenticado a vê nos cartões."""
    from django.http import HttpResponse

    from .models import ModuleState

    state = ModuleState.objects.filter(key=key, image_data__isnull=False).first()
    if not state or not state.image_updated_at:
        raise Http404
    resp = HttpResponse(bytes(state.image_data), content_type="image/webp")
    resp["X-Content-Type-Options"] = "nosniff"
    resp["Cache-Control"] = "private, max-age=86400"  # o endereço leva ?v=<data>, por isso muda quando a imagem muda
    resp["Content-Security-Policy"] = "default-src 'none'; sandbox"
    return resp
