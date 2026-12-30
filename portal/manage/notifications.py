"""Notificações por e-mail de certificados a expirar."""
import os

from django.contrib import messages
from django.shortcuts import redirect, render
from django.views.decorators.http import require_POST


from ..audit import audit
from ..forms import NotificationSettingsForm
from ..models import NotificationLog, NotificationSettings
from .. import notify
from ..pagination import paginate
from ..permissions import perm_required



NOTIFY_ENV_VARS = [notify.SMTP_PASSWORD_ENV, notify.GRAPH_SECRET_ENV]


@perm_required("portal.manage_notifications")
def notifications(request):
    cfg = NotificationSettings.load()
    form = NotificationSettingsForm(request.POST or None, instance=cfg)
    if request.method == "POST" and form.is_valid():
        form.save()
        audit(request, "notifications_updated", "notificações", ", ".join(sorted(form.changed_data)))
        messages.success(request, "Notificações guardadas.")
        return redirect("portal:notifications")
    env = [(name, bool(os.environ.get(name))) for name in NOTIFY_ENV_VARS]
    pending = notify.pending_alerts(cfg)
    log_page, log_keep = paginate(request, NotificationLog.objects.all(), 15, "lp")
    return render(request, "portal/notifications.html", {
        "form": form, "cfg": cfg, "env": env, "pending": pending,
        "log": log_page, "log_keep": log_keep})


@require_POST
@perm_required("portal.manage_notifications")
def notifications_test(request):
    ok, err = notify.send_test(request.user.username)
    audit(request, "notifications_test", "notificações", "ok" if ok else err[:200])
    if ok:
        messages.success(request, "E-mail de teste enviado. Confirme na caixa do Outlook.")
    else:
        messages.error(request, f"Falhou o envio: {err}")
    return redirect("portal:notifications")


@require_POST
@perm_required("portal.manage_notifications")
def notifications_run(request):
    res = notify.run_alerts()
    audit(request, "notifications_run", "notificações", f"{res['alerts']} aviso(s)")
    if res["skipped"]:
        messages.warning(request, res["skipped"])
    elif res["error"]:
        messages.error(request, f"Falhou o envio: {res['error']}")
    elif res["alerts"]:
        messages.success(request, f"{res['alerts']} aviso(s) enviado(s).")
    else:
        messages.info(request, "Nada para avisar neste momento.")
    return redirect("portal:notifications")
