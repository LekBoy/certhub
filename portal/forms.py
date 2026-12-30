import re

from django import forms
from django.contrib.auth.forms import PasswordChangeForm
from django.contrib.auth.models import Group, User
from django.core.exceptions import ValidationError
from django.core.validators import validate_email

from django.utils import timezone

from signing import filecrypt
from signing.certinfo import CertificateError, parse_pkcs12, parse_public_certificate
from signing.models import SigningCertificate, SiteSettings

from . import modules
from .models import NotificationSettings
from .permissions import PLATFORM_PERMISSION_GROUPS, permission_objects

INPUT = "input"
CHECK = "h-4 w-4 rounded border-slate-300 text-brand-600 focus:ring-brand-500"


class TailwindMixin:
    """Aplica as classes Tailwind aos widgets (o CSS é compilado a partir destes ficheiros)."""

    def style_widgets(self):
        for field in self.fields.values():
            w = field.widget
            if isinstance(w, (forms.CheckboxSelectMultiple, forms.CheckboxInput)):
                w.attrs["class"] = CHECK
            elif isinstance(w, forms.FileInput):
                w.attrs["class"] = ("block w-full text-sm text-slate-600 file:mr-4 file:rounded-lg file:border-0 "
                                    "file:bg-brand-50 file:px-4 file:py-2 file:text-sm file:font-semibold "
                                    "file:text-brand-700 hover:file:bg-brand-100")
            else:
                w.attrs["class"] = INPUT
            if isinstance(w, forms.Textarea):
                w.attrs.setdefault("rows", 3)

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.style_widgets()


def actor_perms(actor) -> set[str]:
    """Permissões efetivas (respeitando o acesso aos módulos)."""
    return {p for p in actor.get_all_permissions() if actor.has_perm(p)}


def permission_labels() -> list[tuple[str, str]]:
    items = [(code, label) for _, rows in PLATFORM_PERMISSION_GROUPS for code, label, _ in rows]
    for m in modules.all_modules():
        items.append((m.access_perm, f"Acesso ao módulo {m.name}"))
        items += [(code, label) for _, rows in m.permission_groups for code, label, _ in rows]
    return items


class PasswordForm(TailwindMixin, PasswordChangeForm):
    pass


# ---------------------------------------------------------------- utilizadores
class UserForm(TailwindMixin, forms.ModelForm):
    groups = forms.ModelMultipleChoiceField(queryset=Group.objects.all(), required=False,
                                            widget=forms.CheckboxSelectMultiple, label="Grupos")

    class Meta:
        model = User
        fields = ["username", "first_name", "last_name", "email", "is_active", "is_superuser", "groups"]
        labels = {"username": "Utilizador", "first_name": "Nome", "last_name": "Apelido", "email": "E-mail",
                  "is_active": "Conta ativa", "is_superuser": "Superadministrador (todas as permissões)"}

    def __init__(self, *args, actor, **kwargs):
        super().__init__(*args, **kwargs)
        self.actor = actor
        self.fields["is_active"].initial = True
        if not actor.is_superuser:
            del self.fields["is_superuser"]
        if self.instance.pk:
            self.fields["groups"].initial = self.instance.groups.all()

    def clean_groups(self):
        groups = self.cleaned_data["groups"]
        if self.actor.is_superuser:
            return groups
        current = set(self.instance.groups.values_list("pk", flat=True)) if self.instance.pk else set()
        mine = actor_perms(self.actor)
        for g in groups:
            if g.pk in current:
                continue
            missing = {f"{p.content_type.app_label}.{p.codename}" for p in g.permissions.select_related("content_type")} - mine
            if missing:
                raise forms.ValidationError(f"Não pode atribuir o grupo «{g.name}»: tem permissões que você não tem.")
        return groups

    def save(self, commit=True):
        user = super().save(commit=commit)
        if commit:
            user.groups.set(self.cleaned_data["groups"])
        return user


# ---------------------------------------------------------------------- grupos
class GroupForm(TailwindMixin, forms.ModelForm):
    perms = forms.MultipleChoiceField(choices=[], required=False, widget=forms.CheckboxSelectMultiple, label="Permissões")
    members = forms.ModelMultipleChoiceField(queryset=User.objects.order_by("username"), required=False,
                                             widget=forms.CheckboxSelectMultiple, label="Membros")

    class Meta:
        model = Group
        fields = ["name"]
        labels = {"name": "Nome do grupo"}

    def __init__(self, *args, actor, **kwargs):
        super().__init__(*args, **kwargs)
        self.actor = actor
        self.fields["perms"].choices = permission_labels()
        if self.instance.pk:
            self.fields["perms"].initial = [f"{p.content_type.app_label}.{p.codename}"
                                            for p in self.instance.permissions.select_related("content_type")]
            self.fields["members"].initial = self.instance.user_set.all()

    def clean_perms(self):
        perms = set(self.cleaned_data["perms"])
        if not self.actor.is_superuser:
            have = set(self.initial.get("perms", self.fields["perms"].initial or []))
            extra = perms - have - actor_perms(self.actor)
            if extra:
                raise forms.ValidationError("Não pode dar permissões que você próprio não tem.")
        # sem acesso a um módulo, as permissões desse módulo não fazem sentido: não ficam guardadas
        for m in modules.all_modules():
            if m.access_perm not in perms:
                perms -= set(m.permission_codes)
        return perms

    def save(self, commit=True):
        group = super().save(commit=commit)
        if commit:
            group.permissions.set(permission_objects(self.cleaned_data["perms"]))
            group.user_set.set(self.cleaned_data["members"])
        return group


# ---------------------------------------------------------------- certificados
class CertificateForm(TailwindMixin, forms.ModelForm):
    certificate_file = forms.FileField(
        label="Certificado público (.cer/.crt/.pem)", required=False,
        help_text="Só a parte pública. É rejeitado se não tiver a utilização Code Signing (1.3.6.1.5.5.7.3.3).")
    pfx_file = forms.FileField(
        label="Ficheiro .pfx / .p12", required=False)
    # "new-password" impede o browser de preencher aqui a palavra-passe guardada do login
    pfx_password = forms.CharField(label="Palavra-passe do .pfx", required=False,
                                   widget=forms.PasswordInput(render_value=False, attrs={"autocomplete": "new-password"}))
    allowed_groups = forms.ModelMultipleChoiceField(queryset=Group.objects.all(), required=False,
                                                    widget=forms.CheckboxSelectMultiple, label="Grupos com acesso")
    store_pfx = forms.BooleanField(
        label="Guardar o .pfx cifrado, para os grupos abaixo o poderem descarregar", required=False)
    remove_pfx = forms.BooleanField(label="Apagar o .pfx guardado", required=False)
    download_groups = forms.ModelMultipleChoiceField(
        queryset=Group.objects.all(), required=False, widget=forms.CheckboxSelectMultiple,
        label="Grupos que podem descarregar o .pfx", help_text="Vazio = ninguém (só superadministradores).")

    class Meta:
        model = SigningCertificate
        fields = ["name", "is_active", "method", "store_name", "machine_store", "keypair_alias", "csp_name",
                  "cert_file_path", "custom_command", "timestamp_url", "verify", "allowed_groups", "download_groups",
                  "annual_limit", "subscription_start", "renewal_date", "notes"]
        widgets = {
            "name": forms.TextInput(attrs={"autocomplete": "off"}),
            "subscription_start": forms.DateInput(attrs={"type": "date"}, format="%Y-%m-%d"),
            "renewal_date": forms.DateInput(attrs={"type": "date"}, format="%Y-%m-%d"),
            "custom_command": forms.Textarea(attrs={"rows": 7, "class": "font-mono"}),
        }
        help_texts = {"allowed_groups": "Vazio = qualquer utilizador com permissão de assinar."}

    parsed = None
    _pfx_bytes = None

    def clean_custom_command(self):
        text = self.cleaned_data["custom_command"]
        if text.strip():
            sample = dict.fromkeys(["signtool", "file", "thumbprint", "alias", "csp", "cert_file", "store",
                                    "timestamp_url"], "x")
            for line in text.splitlines():
                try:
                    line.format_map(sample)
                except (KeyError, IndexError, ValueError):
                    raise forms.ValidationError(f"Marcador desconhecido na linha: {line.strip()}")
        return text

    def clean(self):
        data = super().clean()
        upload, pfx = data.get("certificate_file"), data.get("pfx_file")
        self._check_one_file_sent(upload, pfx)
        parsed, field = self._read_certificate(data, upload, pfx)
        if parsed:
            self._check_not_registered(parsed, field)
        if data.get("store_pfx"):
            self._check_can_store_pfx(pfx, parsed)
        self._check_method_fields(data)
        return data

    def _check_one_file_sent(self, upload, pfx):
        if upload and pfx:
            self.add_error("pfx_file", "Envie só um: o .cer público ou o .pfx.")
        elif not self.instance.pk and not upload and not pfx:
            self.add_error("certificate_file", "Envie o certificado público (.cer) ou o .pfx.")

    def _read_certificate(self, data, upload, pfx):
        """Lê o ficheiro enviado. Devolve (dados do certificado, campo onde mostrar erros) ou (None, None)."""
        try:
            if upload:
                return parse_public_certificate(upload.read()), "certificate_file"
            if pfx:
                self._pfx_bytes = pfx.read()
                return parse_pkcs12(self._pfx_bytes, data.get("pfx_password")), "pfx_file"
        except CertificateError as exc:
            field = "pfx_file" if pfx else "certificate_file"
            self.add_error("pfx_password" if pfx and "palavra-passe" in str(exc) else field, str(exc))
        return None, None

    def _check_not_registered(self, parsed, field):
        taken = SigningCertificate.objects.filter(thumbprint=parsed["thumbprint"]).exclude(pk=self.instance.pk)
        if taken.exists():
            self.add_error(field, "Este certificado já está registado.")
        else:
            self.parsed = parsed

    def _check_can_store_pfx(self, pfx, parsed):
        if not pfx:
            self.add_error("store_pfx", "Para guardar, envie o .pfx (e a palavra-passe) neste formulário.")
        elif parsed and not parsed["had_private_key"]:
            self.add_error("store_pfx", "Este ficheiro não contém a chave privada: não há nada para descarregar.")
        elif not filecrypt.is_configured():
            self.add_error("store_pfx", f"O servidor não tem a chave de cifra ({filecrypt.ENV_VAR}). Peça ao administrador do sistema.")

    def _check_method_fields(self, data):
        method = data.get("method")
        Method = SigningCertificate.Method
        if method == Method.KEYLOCKER_ALIAS:
            for name in ("csp_name", "keypair_alias", "cert_file_path"):
                if not data.get(name):
                    self.add_error(name, "Obrigatório neste método.")
        if method == Method.CUSTOM and "{file}" not in (data.get("custom_command") or ""):
            self.add_error("custom_command", "O comando tem de conter {file}.")

    def save(self, commit=True):
        cert = super().save(commit=False)
        if self.parsed:
            for field in ("thumbprint", "subject", "issuer", "serial_number", "key_info", "not_before", "not_after",
                          "source"):
                setattr(cert, field, self.parsed[field])
            cert.had_private_key = self.parsed["had_private_key"]
        if self.cleaned_data.get("remove_pfx"):
            cert.pfx_encrypted, cert.pfx_filename, cert.pfx_stored_at = None, "", None
        if self.cleaned_data.get("store_pfx") and self._pfx_bytes:
            cert.pfx_encrypted = filecrypt.encrypt(self._pfx_bytes)
            safe = "".join(ch if ch.isalnum() or ch in "-_" else "_" for ch in cert.name).strip("_") or "certificado"
            cert.pfx_filename = f"{safe}.pfx"
            cert.pfx_stored_at = timezone.now()
        if commit:
            cert.save()
            self.save_m2m()
        return cert


# ------------------------------------------------------------------ definições
class SiteSettingsForm(TailwindMixin, forms.ModelForm):
    class Meta:
        model = SiteSettings
        fields = ["signtool_path", "timestamp_url", "verify_after_sign", "timeout_seconds", "max_upload_mb",
                  "allowed_extensions", "token_valid_days", "block_at_limit"]

    def clean_allowed_extensions(self):
        value = self.cleaned_data["allowed_extensions"]
        if not [p for p in value.split(",") if p.strip()]:
            raise forms.ValidationError("Indique pelo menos uma extensão.")
        return value

    def clean(self):
        data = super().clean()
        for f in ("timeout_seconds", "max_upload_mb", "token_valid_days"):
            if data.get(f) is not None and data[f] < 1:
                self.add_error(f, "Tem de ser pelo menos 1.")
        return data


class NotificationSettingsForm(TailwindMixin, forms.ModelForm):
    class Meta:
        model = NotificationSettings
        fields = ["enabled", "recipients", "thresholds", "notify_expired", "base_url", "transport", "from_address",
                  "from_name", "smtp_host", "smtp_port", "smtp_security", "smtp_username", "graph_tenant_id",
                  "graph_client_id"]
        widgets = {"recipients": forms.Textarea(attrs={"rows": 3})}

    def clean_recipients(self):
        value = self.cleaned_data["recipients"]
        bad = []
        for addr in re.split(r"[\s,;]+", value):
            if not addr:
                continue
            try:
                validate_email(addr)
            except ValidationError:
                bad.append(addr)
        if bad:
            raise forms.ValidationError("E-mail inválido: " + ", ".join(bad[:3]))
        return value

    def clean_thresholds(self):
        parts = [p.strip() for p in self.cleaned_data["thresholds"].split(",") if p.strip()]
        if not parts or not all(p.isdigit() and 0 < int(p) <= 730 for p in parts):
            raise forms.ValidationError("Use números de dias entre 1 e 730, separados por vírgula. Ex.: 30,15,7,3,1")
        return ",".join(str(n) for n in sorted({int(p) for p in parts}, reverse=True))

    def clean_base_url(self):
        v = self.cleaned_data["base_url"].strip().rstrip("/")
        if v and not v.startswith(("http://", "https://")):
            raise forms.ValidationError("Comece por http:// ou https://")
        return v

    def clean(self):
        d = super().clean()
        if d.get("enabled"):
            if not d.get("recipients", "").strip():
                self.add_error("recipients", "Indique pelo menos um destinatário para ativar.")
            if not d.get("from_address"):
                self.add_error("from_address", "Indique o remetente para ativar.")
            if d.get("transport") == "smtp" and not d.get("smtp_host"):
                self.add_error("smtp_host", "Indique o servidor SMTP.")
            if d.get("transport") == "graph":
                for f in ("graph_tenant_id", "graph_client_id"):
                    if not d.get(f):
                        self.add_error(f, "Obrigatório para Microsoft Graph.")
        return d
