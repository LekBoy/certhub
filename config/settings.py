"""Definições do InfraHub. Os valores que mudam por servidor vêm de variáveis de ambiente (ficheiro .env)."""
import os
import sys
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")


SECRET_KEY = os.environ["DJANGO_SECRET_KEY"]
DEBUG = os.environ.get("DJANGO_DEBUG") == "1"
ALLOWED_HOSTS = [h.strip() for h in os.environ.get("DJANGO_ALLOWED_HOSTS", "localhost,127.0.0.1").split(",") if h.strip()]

# Produção atrás de HTTPS (IIS): DJANGO_BEHIND_HTTPS=1 ativa cookies seguros, HSTS e redirecionamento.
if os.environ.get("DJANGO_BEHIND_HTTPS") == "1":
    SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
    SESSION_COOKIE_SECURE = True
    CSRF_COOKIE_SECURE = True
    SECURE_SSL_REDIRECT = os.environ.get("DJANGO_SSL_REDIRECT", "1") == "1"
    SECURE_HSTS_SECONDS = int(os.environ.get("DJANGO_HSTS_SECONDS", "31536000"))
    SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_REFERRER_POLICY = "same-origin"
# Content-Security-Policy (portal/csp.py). Report-only: só regista no navegador, não bloqueia (para testar).
CSP_ENABLED = os.environ.get("INFRAHUB_CSP", "1") != "0"
CSP_REPORT_ONLY = os.environ.get("INFRAHUB_CSP_REPORT_ONLY") == "1"
CSRF_TRUSTED_ORIGINS = [o.strip() for o in os.environ.get("DJANGO_CSRF_TRUSTED_ORIGINS", "").split(",") if o.strip()]


INSTALLED_APPS = [
    'django.contrib.admin',
    'django.contrib.auth',
    'django.contrib.contenttypes',
    'django.contrib.sessions',
    'django.contrib.messages',
    'django.contrib.staticfiles',
    'inventory',
    'signing',
    'portal',
    'servidores',  # depois do portal: o CertHub continua o primeiro módulo
]

MIDDLEWARE = [
    'django.middleware.security.SecurityMiddleware',
    'portal.csp.CSPMiddleware',
    'whitenoise.middleware.WhiteNoiseMiddleware',
    'django.contrib.sessions.middleware.SessionMiddleware',
    'django.middleware.common.CommonMiddleware',
    'django.middleware.csrf.CsrfViewMiddleware',
    'django.contrib.auth.middleware.AuthenticationMiddleware',
    'portal.middleware.SessionLimitMiddleware',
    'portal.middleware.ForcePasswordChangeMiddleware',
    'portal.middleware.MFARequiredMiddleware',
    'portal.middleware.DjangoAdminGuardMiddleware',
    'portal.middleware.ModuleAccessMiddleware',
    'django.contrib.messages.middleware.MessageMiddleware',
    'django.middleware.clickjacking.XFrameOptionsMiddleware',
]

AUTHENTICATION_BACKENDS = ['portal.backends.ModuleAccessBackend']

ROOT_URLCONF = 'config.urls'

TEMPLATES = [
    {
        'BACKEND': 'django.template.backends.django.DjangoTemplates',
        'DIRS': [BASE_DIR / 'templates'],
        'APP_DIRS': True,
        'OPTIONS': {
            'context_processors': [
                'django.template.context_processors.request',
                'django.contrib.auth.context_processors.auth',
                'django.contrib.messages.context_processors.messages',
                'portal.context.navigation',
                'portal.csp.nonce',
            ],
        },
    },
]

WSGI_APPLICATION = 'config.wsgi.application'


# SQLite por defeito (desenvolvimento e testes). Em produção: DB_ENGINE=postgresql + variáveis DB_*.
if os.environ.get("DB_ENGINE", "sqlite").lower() in ("postgresql", "postgres"):
    DATABASES = {
        'default': {
            'ENGINE': 'django.db.backends.postgresql',
            'NAME': os.environ.get("DB_NAME", "infrahub"),
            'USER': os.environ.get("DB_USER", "infrahub"),
            'PASSWORD': os.environ["DB_PASSWORD"],
            'HOST': os.environ.get("DB_HOST", "localhost"),
            'PORT': os.environ.get("DB_PORT", "5432"),
            'CONN_MAX_AGE': 60,
        }
    }
else:
    DATABASES = {
        'default': {
            'ENGINE': 'django.db.backends.sqlite3',
            'NAME': BASE_DIR / 'db.sqlite3',
        }
    }

# Armazenamento de ficheiros. Por defeito: disco local (o InfraHub não guarda ficheiros por defeito).
# MinIO (S3) é opcional: define MINIO_ENDPOINT, MINIO_ACCESS_KEY, MINIO_SECRET_KEY e MINIO_BUCKET_NAME no .env
# (nunca no código) e instala requirements-prod.txt (django-storages).
#  - só isto:           fica disponível como storages["minio"] (uso explícito, casos específicos);
#  - com MINIO_DEFAULT=1: passa a ser também o armazenamento por defeito, e qualquer FileField/ImageField
#                         (sem storage=) grava no MinIO, sem alterar os modelos.
STORAGES = {
    "default": {"BACKEND": "django.core.files.storage.FileSystemStorage"},
    "staticfiles": {"BACKEND": "django.contrib.staticfiles.storage.StaticFilesStorage"},
}
if os.environ.get("MINIO_ENDPOINT"):
    INSTALLED_APPS.append("storages")
    STORAGES["minio"] = {
        "BACKEND": "storages.backends.s3.S3Storage",
        "OPTIONS": {
            "endpoint_url": os.environ["MINIO_ENDPOINT"],  # a API (9000), não a consola (9001)
            "access_key": os.environ["MINIO_ACCESS_KEY"],
            "secret_key": os.environ["MINIO_SECRET_KEY"],
            "bucket_name": os.environ.get("MINIO_BUCKET_NAME", "infrahub"),
            "region_name": "us-east-1",
            "addressing_style": "path",  # obrigatório para o MinIO
            "signature_version": "s3v4",
            "default_acl": None,
            "querystring_auth": True,  # URLs assinadas (ficheiros privados)
            "querystring_expire": 3600,
            "file_overwrite": False,
        },
    }
    if os.environ.get("MINIO_DEFAULT") == "1":
        STORAGES["default"] = STORAGES["minio"]


AUTH_PASSWORD_VALIDATORS = [
    {
        'NAME': 'django.contrib.auth.password_validation.UserAttributeSimilarityValidator',
    },
    {
        'NAME': 'django.contrib.auth.password_validation.MinimumLengthValidator',
        'OPTIONS': {'min_length': 12},
    },
    {
        'NAME': 'django.contrib.auth.password_validation.CommonPasswordValidator',
    },
    {
        'NAME': 'django.contrib.auth.password_validation.NumericPasswordValidator',
    },
]


LANGUAGE_CODE = 'pt-pt'

TIME_ZONE = 'Europe/Lisbon'

USE_I18N = True

USE_TZ = True


STATIC_URL = 'static/'
STATICFILES_DIRS = [BASE_DIR / 'static']
STATIC_ROOT = BASE_DIR / 'staticfiles'

DEFAULT_AUTO_FIELD = 'django.db.models.BigAutoField'


# Assinatura de código (SignTool). Tem de correr num servidor Windows com o SignTool
# (Windows SDK) e o certificado Code Signing importado no certificate store.
SIGNTOOL_PATH = os.environ.get("SIGNTOOL_PATH", r"C:\Program Files (x86)\Windows Kits\10\bin\x64\signtool.exe")
# Servidor de timestamp RFC 3161 (ex.: TSA interna). Vazio = assina sem timestamp: a assinatura
# deixa de ser válida quando o certificado expirar. Funciona com certificados emitidos internamente.
SIGN_TIMESTAMP_URL = os.environ.get("SIGN_TIMESTAMP_URL", "").strip()
SIGN_VERIFY = os.environ.get("SIGN_VERIFY", "1") == "1"
SIGN_TIMEOUT_SECONDS = 120
SIGN_MAX_UPLOAD_MB = int(os.environ.get("SIGN_MAX_UPLOAD_MB", "100"))
SIGN_ALLOWED_EXTENSIONS = {".dll", ".exe", ".msi", ".cab", ".nupkg", ".msix", ".appx", ".sys", ".ocx", ".ps1"}

# Django admin («Admin técnico»): desligado por defeito (/admin/ devolve 404). Ligar só em emergência, no .env do servidor.
DJANGO_ADMIN_ENABLED = os.environ.get("INFRAHUB_ENABLE_DJANGO_ADMIN", "0") == "1"

# Sessão: expira após 30 min sem atividade (renova a cada pedido) e dura no máximo 12 h desde o login.
SESSION_IDLE_MINUTES = int(os.environ.get("INFRAHUB_SESSION_IDLE_MINUTES", "30"))
SESSION_MAX_HOURS = int(os.environ.get("INFRAHUB_SESSION_MAX_HOURS", "12"))
SESSION_COOKIE_AGE = SESSION_IDLE_MINUTES * 60
SESSION_SAVE_EVERY_REQUEST = True
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
LOGIN_URL = "/login/"
LOGIN_REDIRECT_URL = "/"
LOGOUT_REDIRECT_URL = "/login/"

# Nos testes, um hash de palavras-passe barato (mais rápido)
if "test" in sys.argv:
    PASSWORD_HASHERS = ["django.contrib.auth.hashers.MD5PasswordHasher"]
