"""A conta do utilizador: dados, palavra-passe e MFA."""

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.contrib.auth.views import PasswordChangeView
from django.shortcuts import redirect, render
from django.urls import reverse_lazy


from ..forms import PasswordForm
from ..models import UserProfile



@login_required
def account(request):
    if request.method == "POST":
        u = request.user
        u.first_name = request.POST.get("first_name", "").strip()[:150]
        u.last_name = request.POST.get("last_name", "").strip()[:150]
        u.email = request.POST.get("email", "").strip()[:254]
        u.save(update_fields=["first_name", "last_name", "email"])
        messages.success(request, "Dados guardados.")
        return redirect("portal:account")
    return render(request, "portal/account.html")


class PasswordChange(PasswordChangeView):
    template_name = "portal/password.html"
    form_class = PasswordForm
    success_url = reverse_lazy("portal:dashboard")

    def form_valid(self, form):
        response = super().form_valid(form)
        profile = UserProfile.for_user(self.request.user)
        if profile.must_change_password:
            profile.must_change_password = False
            profile.save(update_fields=["must_change_password"])
        messages.success(self.request, "Palavra-passe alterada.")
        return response
