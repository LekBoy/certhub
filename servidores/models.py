import hashlib
import secrets
from datetime import timedelta

from django.db import models
from django.utils import timezone


STALE_DAYS = 3  # sem contacto há mais do que isto = «sem contacto»

STATUSES = [  # (código, rótulo, classe do distintivo)
    ("ok", "Em dia", "badge-green"),
    ("stopped", "Serviço parado", "badge-red"),
    ("stale", "Sem contacto", "badge-amber"),
    ("no_agent", "Sem agente", "badge-red"),
    ("never", "Nunca reportou", "badge-slate"),
]


KINDS = [  # (código, rótulo) — pelo nome do sistema operativo
    ("server", "Servidor"),
    ("pc", "PC"),
    ("unknown", "Desconhecido"),
]


def kind_filter(kind: str, prefix: str = "") -> models.Q:
    """Filtro por tipo. `prefix` serve para filtrar a partir de outro modelo (ex.: «server__»).
    «Windows Server …» = servidor; qualquer outro nome de SO = PC; sem SO = desconhecido."""
    server = models.Q(**{f"{prefix}os__icontains": "server"})
    unknown = models.Q(**{f"{prefix}os": ""})
    return {"server": server, "unknown": unknown, "pc": ~server & ~unknown}[kind]


def status_filters(now=None) -> dict:
    """Condições (exclusivas) de cada estado, para filtrar e contar na base de dados."""
    cutoff = (now or timezone.now()) - timedelta(days=STALE_DAYS)
    fresh = models.Q(last_report__gte=cutoff)
    return {
        "never": models.Q(last_report__isnull=True),
        "stale": models.Q(last_report__lt=cutoff),
        "no_agent": fresh & models.Q(agent_installed=False),
        "stopped": fresh & models.Q(agent_installed=True, agent_running=False),
        "ok": fresh & models.Q(agent_installed=True, agent_running=True),
    }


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
            ("view_vulnerabilities", "Ver vulnerabilidades"),
            ("manage_vulnerabilities", "Gerir vulnerabilidades"),
        ]

    def __str__(self):
        return self.name

    @property
    def kind(self) -> str:
        if not self.os:
            return "unknown"
        return "server" if "server" in self.os.lower() else "pc"

    @property
    def kind_label(self) -> str:
        return dict(KINDS)[self.kind]

    @property
    def status(self) -> str:
        if self.last_report is None:
            return "never"
        if self.last_report < timezone.now() - timedelta(days=STALE_DAYS):
            return "stale"
        if not self.agent_installed:
            return "no_agent"
        return "ok" if self.agent_running else "stopped"

    @property
    def status_label(self) -> str:
        return next(label for code, label, _ in STATUSES if code == self.status)

    @property
    def status_class(self) -> str:
        return next(css for code, _, css in STATUSES if code == self.status)

    @property
    def days_since_report(self):
        return None if self.last_report is None else (timezone.now() - self.last_report).days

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

    @property
    def install_date_display(self) -> str:
        """O Windows guarda AAAAMMDD; mostra DD/MM/AAAA (outros formatos ficam como vêm)."""
        d = self.install_date
        return f"{d[6:8]}/{d[4:6]}/{d[:4]}" if len(d) == 8 and d.isdigit() else d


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


class Vulnerability(models.Model):
    """Regra declarada à mão: «este programa, nestas versões, é vulnerável». O InfraHub cruza-a com o inventário."""

    class Severity(models.TextChoices):
        CRITICAL = "critical", "Crítica"
        HIGH = "high", "Alta"
        MEDIUM = "medium", "Média"
        LOW = "low", "Baixa"

    title = models.CharField("título", max_length=200)
    names = models.TextField("nomes do programa", help_text="Um por linha.")
    min_version = models.CharField("a partir da versão", max_length=64, blank=True)
    fixed_version = models.CharField("corrigida na versão", max_length=64, blank=True)
    severity = models.CharField("gravidade", max_length=10, choices=Severity.choices, default=Severity.HIGH)
    reference = models.CharField("referência", max_length=300, blank=True)
    note = models.TextField("nota", blank=True)
    auto_notify = models.BooleanField("avisar automaticamente", default=True,
                                      help_text="O comando diário envia o resumo quando há computadores afetados novos.")
    resolved_at = models.DateTimeField(null=True, blank=True, editable=False)
    notified_servers = models.JSONField(default=list, blank=True, editable=False)  # computadores já incluídos num aviso
    created_by = models.ForeignKey("auth.User", null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return self.title

    @property
    def name_list(self) -> list[str]:
        return [n.strip() for n in self.names.splitlines() if n.strip()]

    @property
    def severity_class(self) -> str:
        return {"critical": "badge-red", "high": "badge-red", "medium": "badge-amber", "low": "badge-slate"}[self.severity]

    @property
    def reference_url(self) -> str:
        return self.reference if self.reference.startswith("https://") else ""

    @property
    def versions_label(self) -> str:
        if self.min_version and self.fixed_version:
            return f"de {self.min_version} até antes de {self.fixed_version}"
        if self.fixed_version:
            return f"antes de {self.fixed_version}"
        if self.min_version:
            return f"{self.min_version} e superiores"
        return "todas as versões"


class VulnSettings(models.Model):
    """Definições do envio de avisos de vulnerabilidades (uma só linha)."""

    allowed_domains = models.TextField(
        "domínios permitidos", default="bca.cv",
        help_text="Só se envia para endereços destes domínios (um por linha). Vazio = não se envia nada.")

    @classmethod
    def load(cls) -> "VulnSettings":
        return cls.objects.get_or_create(pk=1)[0]

    @property
    def domains(self) -> list[str]:
        raw = self.allowed_domains.replace(",", "\n").splitlines()
        return [d.strip().lower().lstrip("@") for d in raw if d.strip()]


class VulnRecipient(models.Model):
    name = models.CharField("nome", max_length=100, blank=True)
    email = models.EmailField("e-mail", unique=True)  # sempre em minúsculas
    is_active = models.BooleanField("ativo", default=True)
    created_at = models.DateTimeField(auto_now_add=True)
    created_by = models.ForeignKey("auth.User", null=True, blank=True, on_delete=models.SET_NULL, related_name="+")

    class Meta:
        ordering = ["email"]

    def __str__(self):
        return self.email

    def save(self, *args, **kwargs):
        self.email = self.email.strip().lower()
        super().save(*args, **kwargs)


class VulnEmailLog(models.Model):
    """Cada envio (ou tentativa) do resumo de uma vulnerabilidade."""

    vulnerability = models.ForeignKey(Vulnerability, null=True, on_delete=models.SET_NULL, related_name="emails")
    title = models.CharField(max_length=200)
    at = models.DateTimeField(auto_now_add=True)
    sent_by = models.CharField(max_length=150, blank=True)
    recipients = models.TextField(blank=True)
    ok = models.BooleanField(default=False)
    error = models.CharField(max_length=500, blank=True)

    class Meta:
        ordering = ["-at", "-id"]
