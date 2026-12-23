import hashlib
import secrets
from datetime import timedelta

from django.db import models
from django.utils import timezone


class Server(models.Model):
    """Servidor esperado (lista importada do AD). Só estes podem enviar relatórios."""

    name = models.CharField("nome", max_length=255, unique=True)  # sempre em minúsculas
    ip_address = models.GenericIPAddressField("IP esperado", null=True, blank=True)
    os = models.CharField("sistema operativo", max_length=255, blank=True)
    is_active = models.BooleanField("ativo", default=True)
    created_at = models.DateTimeField(auto_now_add=True)

    # última informação recebida
    last_report = models.DateTimeField("último contacto", null=True, blank=True)
    last_ip = models.GenericIPAddressField("último IP", null=True, blank=True)
    agent_installed = models.BooleanField("agente instalado", default=False)
    agent_version = models.CharField("versão do agente", max_length=64, blank=True)
    agent_running = models.BooleanField("agente a correr", default=False)
    has_iis = models.BooleanField("tem IIS", default=False)

    class Meta:
        ordering = ["name"]
        permissions = [
            ("access_servidores", "Aceder ao módulo Servidores"),
            ("manage_servers", "Gerir servidores e tokens"),
        ]

    def __str__(self):
        return self.name

    def save(self, *args, **kwargs):
        self.name = self.name.strip().lower()
        super().save(*args, **kwargs)


class ReportToken(models.Model):
    """Token que só serve para ENVIAR relatórios (não lê nem assina nada). Guarda-se apenas o hash."""

    name = models.CharField("descrição", max_length=255)
    token_hash = models.CharField(max_length=64, unique=True, editable=False)
    token_prefix = models.CharField(max_length=8, editable=False)
    expires_at = models.DateTimeField(editable=False)
    is_active = models.BooleanField("ativo", default=True)
    last_used = models.DateTimeField(null=True, blank=True, editable=False)
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.name} ({self.token_prefix}…)"

    @staticmethod
    def hash_token(raw: str) -> str:
        return hashlib.sha256(raw.encode()).hexdigest()

    def set_new_token(self, valid_days: int = 365) -> str:
        """Devolve o token em claro; só o hash é guardado. Quem chama faz save()."""
        raw = secrets.token_urlsafe(32)
        self.token_hash = self.hash_token(raw)
        self.token_prefix = raw[:8]
        self.expires_at = timezone.now() + timedelta(days=valid_days)
        return raw

    @property
    def valid(self):
        return self.is_active and self.expires_at > timezone.now()


class InstalledProgram(models.Model):
    """Programa instalado num servidor (da última recolha). `removed_at` preenchido = já não aparece."""

    class Scope(models.TextChoices):
        MACHINE = "machine", "Máquina"
        USER = "user", "Utilizador"

    server = models.ForeignKey(Server, on_delete=models.CASCADE, related_name="programs")
    name = models.CharField("programa", max_length=255)
    version = models.CharField("versão", max_length=128, blank=True)
    publisher = models.CharField("fabricante", max_length=255, blank=True)
    install_date = models.CharField("data de instalação", max_length=32, blank=True)
    scope = models.CharField(max_length=8, choices=Scope.choices, default=Scope.MACHINE)
    first_seen = models.DateTimeField(auto_now_add=True)
    last_seen = models.DateTimeField()
    removed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["name"]
        constraints = [models.UniqueConstraint(fields=["server", "name", "scope"], name="uniq_program_per_server")]
        indexes = [models.Index(fields=["name"])]

    def __str__(self):
        return f"{self.name} {self.version}".strip()


class ProgramChange(models.Model):
    """Histórico: só as mudanças (instalado, removido, versão alterada), depois da primeira recolha."""

    class Kind(models.TextChoices):
        INSTALLED = "installed", "Instalado"
        REMOVED = "removed", "Removido"
        UPDATED = "updated", "Versão alterada"

    server = models.ForeignKey(Server, on_delete=models.CASCADE, related_name="changes")
    name = models.CharField(max_length=255)
    kind = models.CharField(max_length=10, choices=Kind.choices)
    old_version = models.CharField(max_length=128, blank=True)
    new_version = models.CharField(max_length=128, blank=True)
    at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["-at", "-id"]
