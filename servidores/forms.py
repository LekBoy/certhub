import re

from django import forms

from portal.forms import TailwindMixin

from .importer import NAME_RE
from . import versions, vulnmail
from .models import Server, VulnRecipient, VulnSettings, Vulnerability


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


class VulnerabilityForm(TailwindMixin, forms.ModelForm):
    class Meta:
        model = Vulnerability
        fields = ["title", "names", "min_version", "fixed_version", "severity", "reference", "note", "auto_notify"]
        widgets = {"names": forms.Textarea(attrs={"rows": 3}), "note": forms.Textarea(attrs={"rows": 3})}
        help_texts = {
            "title": "Ex.: OpenSSL 3.x anterior a 3.0.13",
            "names": "Um por linha. Basta o nome conter o texto (sem distinguir maiúsculas): «openssl» apanha «OpenSSL 3.0.1 (64-bit)». Mínimo 3 letras.",
            "min_version": "Opcional. Só números separados por pontos (ex.: 3.0.0). Vazio = desde a primeira.",
            "fixed_version": "Opcional. Versão que já corrige o problema: são afetadas as anteriores. Vazio = todas as versões.",
            "reference": "CVE ou ligação (https://…).",
        }

    def clean_names(self):
        lines = [n.strip() for n in self.cleaned_data["names"].splitlines() if n.strip()]
        if not lines:
            raise forms.ValidationError("Indique pelo menos um nome de programa.")
        if any(len(n) < 3 for n in lines):
            raise forms.ValidationError("Cada nome precisa de pelo menos 3 caracteres (senão apanhava programas a mais).")
        return "\n".join(lines)

    def _version(self, field):
        value = self.cleaned_data[field].strip()
        if value and versions.parse(value) is None:
            raise forms.ValidationError("Use só números separados por pontos, como 3.0.13.")
        return value

    def clean_min_version(self):
        return self._version("min_version")

    def clean_fixed_version(self):
        return self._version("fixed_version")

    def clean(self):
        data = super().clean()
        lo, hi = data.get("min_version"), data.get("fixed_version")
        if lo and hi and versions.compare(versions.parse(lo), versions.parse(hi)) >= 0:
            self.add_error("fixed_version", "A versão corrigida tem de ser superior à versão inicial.")
        return data


class RecipientForm(TailwindMixin, forms.ModelForm):
    class Meta:
        model = VulnRecipient
        fields = ["name", "email"]
        labels = {"name": "Nome (opcional)", "email": "E-mail"}

    def clean_email(self):
        email = vulnmail.clean_email(self.cleaned_data["email"])
        domains = VulnSettings.load().domains
        if not vulnmail.domain_allowed(email, domains):
            allowed = ", ".join("@" + d for d in domains) or "nenhum definido"
            raise forms.ValidationError(f"Só são aceites endereços da empresa. Domínios permitidos: {allowed}.")
        if VulnRecipient.objects.filter(email=email).exists():
            raise forms.ValidationError("Este e-mail já está na lista.")
        return email


class DomainsForm(TailwindMixin, forms.ModelForm):
    class Meta:
        model = VulnSettings
        fields = ["allowed_domains"]
        widgets = {"allowed_domains": forms.Textarea(attrs={"rows": 2, "aria-label": "Domínios permitidos"})}

    def clean_allowed_domains(self):
        raw = self.cleaned_data["allowed_domains"].replace(",", "\n").splitlines()
        domains = [d.strip().lower().lstrip("@") for d in raw if d.strip()]
        for d in domains:
            if not re.fullmatch(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+", d):
                raise forms.ValidationError(f"«{d}» não é um domínio válido (ex.: bca.cv).")
        return "\n".join(domains)
