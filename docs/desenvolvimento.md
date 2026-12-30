# Guia de desenvolvimento

Para continuar o InfraHub sem ajuda de ferramentas externas. Para criar um módulo novo, ver [modules.md](modules.md).

## Pôr a funcionar

```powershell
python -m venv venv
venv\Scripts\pip install -r requirements-prod.txt
npm install
$env:DJANGO_SECRET_KEY = "qualquer-valor-em-desenvolvimento"
python manage.py migrate
python manage.py createsuperuser
python manage.py runserver
```

Sem `DB_ENGINE=postgresql`, usa um SQLite local (`db.sqlite3`, fora do Git).

## Antes de guardar o trabalho

```powershell
python manage.py test        # tem de acabar em OK
npm run build:css            # sempre que mudar classes nos templates
```

O CSS é gerado pelo Tailwind a partir dos templates. Se uma classe nova não aparecer no ecrã, falta correr `npm run build:css`.
O ficheiro `static/css/app.css` vai para o Git, porque a VM não tem Node.

## Onde está cada coisa

| Pasta | O que tem |
| --- | --- |
| `portal/` | Plataforma: login, utilizadores, grupos, módulos, notificações, auditoria, MFA |
| `signing/` | CertHub: assinatura de código |
| `inventory/` | CertHub: inventário de certificados |
| `servidores/` | Computadores: estado do agente, software instalado, vulnerabilidades |
| `templates/` | Base da interface e peças reutilizáveis (`_field.html`, `_pagination.html`…) |
| `assets/app.css` | Os componentes de estilo (ver abaixo) |
| `scripts/windows/` | Scripts PowerShell que correm nos computadores (GPO) |
| `docs/` | Guias de instalação e de operação |

Cada app segue o mesmo padrão: `models.py` (dados), `forms.py` (formulários), `views.py` (páginas), `urls.py` (endereços), `templates/`.
Nas apps maiores, `views` é uma pasta com um ficheiro por assunto (`portal/manage/`, `servidores/views/`); o `__init__.py` reúne as páginas para os endereços, e as constantes partilhadas estão em `_common.py`.

## Componentes de estilo

Em vez de repetir listas de classes, usar estas (definidas em `assets/app.css`):

| Classe | Para quê |
| --- | --- |
| `btn-primary`, `btn-secondary`, `btn-danger` | Botões |
| `card` | Caixa branca com sombra |
| `input`, `select`, `label` | Campos de formulário |
| `table`, `th`, `td`, `empty` | Tabelas (`empty` é a linha «sem resultados») |
| `badge-green`, `badge-amber`, `badge-red`, `badge-slate` | Estados |
| `alert-error`, `alert-success`, `alert-info` | Mensagens |
| `stat-label`, `stat-value` | Números grandes nos painéis |

As cores da marca são `brand` (azul) e `accent` (vermelho), definidas em `tailwind.config.js`.

## Páginas de listagem: o padrão

1. A vista filtra com `request.GET`, pagina com `paginate(request, queryset)` e devolve `page` e `keep`.
2. O template usa o formulário de filtros (`select`/`input`), a tabela (`table`) e termina com `{% include "_pagination.html" with label="..." %}`.
3. A exportação usa `csv_response(...)` de `portal/csvutil.py`, que trata do Excel (UTF-8, `;`) e de fórmulas maliciosas.

## Segurança: o que não mudar sem pensar

- Segredos nunca vão para o código nem para o Git: ficam em `.env` ou em variáveis de ambiente.
- Toda a vista protegida usa `@perm_required("app.permissao")`.
- Alterações administrativas registam-se com `audit(request, "acao", alvo, detalhe, module="...")`.
- Dados escritos pelos utilizadores aparecem nos templates sem `|safe`, para o Django os escapar.
