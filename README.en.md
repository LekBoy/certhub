# InfraHub

Internal infrastructure platform for BCA, built with Django. The interface and most comments are in **European Portuguese**.
The Portuguese [README.md](README.md) has the full feature description; this page is the short version for a developer taking over.

## What it is

A set of **modules** behind one login. Each module has its own menu, pages and permissions.

| Module | URL prefix | App folder | What it does |
| --- | --- | --- | --- |
| CertHub | `/certhub/` | `signing/`, `inventory/` | Code signing with SignTool (nobody receives the `.pfx`) and a certificate inventory |
| Computadores | `/servidores/` | `servidores/` | PCs and servers: monitoring-agent status, installed software, vulnerability rules |
| Administration | `/manage/` | `portal/` | Users, groups, modules, notifications, audit log, MFA |

**Naming note:** the Computadores module still uses the old internal name `servidores` (folder, `Server` model, URL).
Renaming it would touch migrations and URLs, so it was left as is.

## Run it locally

```bash
python -m venv venv && source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements-prod.txt   # includes waitress, needed by some tests
export DJANGO_SECRET_KEY=any-value-for-development     # Windows: $env:DJANGO_SECRET_KEY = "..."
python manage.py migrate
python manage.py createsuperuser
python manage.py runserver
```

Without `DB_ENGINE=postgresql` it uses a local SQLite file (`db.sqlite3`, ignored by Git). Production uses PostgreSQL.

## Before you commit

```bash
python manage.py test           # must end in OK
npm install && npm run build:css  # whenever you change CSS classes in templates
```

The CSS is compiled by Tailwind from the templates and **committed** (`static/css/app.css`), because the production VM has no Node.
If a new class does not show up on screen, the CSS was not rebuilt. The CI fails when the committed CSS is out of date.

## Where things are

- `portal/`: platform (login, MFA, users, groups, module registry in `modules.py`). Admin pages are in `portal/manage/`, one file per subject.
- `servidores/`: models, forms, `views/` (one file per subject), `versions.py` (version comparison), `vulnmail.py` and `vulnalerts.py` (e-mail alerts).
- `templates/` and `assets/app.css`: base layout and the reusable style classes (`btn-primary`, `card`, `table`, `input`, `alert-*`, ...).
- `scripts/windows/`: PowerShell scripts that run on managed computers through GPO.
- `docs/`: operation guides (deploy on Windows/IIS, security, notifications, GPO). Start with [docs/desenvolvimento.md](docs/desenvolvimento.md) (Portuguese).

## Things to know

- **Permissions have two layers:** access to a module, then fine permissions inside it ([docs/modules.md](docs/modules.md)).
- **Secrets never go in code or the database:** they live in `.env` or in server environment variables.
- **Every protected view** uses `@perm_required("app.permission")`, and administrative changes are recorded with `audit(...)`.
- **Deployment** is a Windows Server with IIS, waitress and PostgreSQL, updated with `update.ps1` ([docs/deploy-windows.md](docs/deploy-windows.md)).
- The e-mail alerts (certificates and vulnerabilities) need the mail settings configured in the Administration pages before they send anything.
