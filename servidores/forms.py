from django import forms

from portal.forms import TailwindMixin

from .importer import NAME_RE
from .models import Server


class ServerForm(TailwindMixin, forms.ModelForm):
    class Meta:
        model = Server
        fields = ["name", "ip_address", "os"]
        labels = {"name": "Nome do servidor", "ip_address": "IP (opcional)", "os": "Sistema operativo (opcional)"}
        help_texts = {
            "name": "O nome do computador, como no AD (sem o domínio). Ex.: bcadsiep01",
            "ip_address": "Se preencher, o InfraHub só aceita relatórios vindos deste IP.",
        }

    def clean_name(self):
        name = self.cleaned_data["name"].strip().lower()
        if not NAME_RE.match(name):
            raise forms.ValidationError("Use só letras, números, ponto, hífen e sublinhado (sem espaços nem o domínio).")
        if Server.objects.filter(name=name).exists():
            raise forms.ValidationError("Este servidor já está na lista.")
        return name
