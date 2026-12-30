"""Tokens de todos os utilizadores e definições do CertHub."""
import os

from django.contrib import messages
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_POST

from signing.models import SigningToken, SiteSettings

from ..audit import audit
from ..forms import SiteSettingsForm
from ..pagination import paginate
from ..permissions import perm_required



@perm_required("portal.manage_tokens")
def tokens_all(request):
    qs = SigningToken.objects.select_related("user").order_by("-created_at")
    page, keep = paginate(request, qs)
    return render(request, "portal/tokens_all.html", {"tokens": page, "page": page, "keep": keep})


@perm_required("portal.manage_tokens")
@require_POST
def token_revoke(request, pk):
    token = get_object_or_404(SigningToken, pk=pk)
    token.is_active = False
    token.save(update_fields=["is_active"])
    audit(request, "token_revoked", f"{token.name} ({token.user.username})")
    messages.success(request, f"Token «{token.name}» de {token.user.username} revogado.")
    return redirect("portal:tokens_all")


ENV_VARS = ["SM_HOST", "SM_API_KEY", "SM_CLIENT_CERT_FILE", "SM_CLIENT_CERT_PASSWORD"]


@perm_required("portal.manage_settings")
def settings_page(request):
    site = SiteSettings.load()
    form = SiteSettingsForm(request.POST or None, instance=site)
    if request.method == "POST" and form.is_valid():
        form.save()
        audit(request, "settings_updated", "definições", ", ".join(sorted(form.changed_data)))
        messages.success(request, "Definições guardadas.")
        return redirect("portal:settings")
    env = [(name, bool(os.environ.get(name))) for name in ENV_VARS]
    return render(request, "portal/settings.html", {"form": form, "env": env})
