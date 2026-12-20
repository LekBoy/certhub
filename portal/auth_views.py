from django.contrib.auth.forms import AuthenticationForm
from django.contrib.auth.views import LoginView

from . import lockout, mfa
from .mfa_views import begin_login
from .clientip import client_ip


class InfraAuthenticationForm(AuthenticationForm):
    error_messages = {
        **AuthenticationForm.error_messages,
        # a mesma mensagem para palavra-passe errada, nome inexistente e conta bloqueada: não revela quais contas existem
        "invalid_login": "Utilizador ou palavra-passe incorretos, ou conta bloqueada. Se precisar, peça a um administrador.",
    }


class InfraLoginView(LoginView):
    template_name = "registration/login.html"
    form_class = InfraAuthenticationForm
    redirect_authenticated_user = True

    def form_valid(self, form):
        user = form.get_user()
        if mfa.has_mfa(user):  # 2.º passo: ainda não há sessão iniciada
            return begin_login(self.request, user, self.get_success_url())
        return super().form_valid(form)

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        ctx["expired"] = self.request.GET.get("expired") == "1"
        return ctx

    def post(self, request, *args, **kwargs):
        if lockout.ip_blocked(client_ip(request)):
            ctx = self.get_context_data(form=self.get_form_class()(request), ip_blocked=True)
            return self.render_to_response(ctx, status=429)
        return super().post(request, *args, **kwargs)
