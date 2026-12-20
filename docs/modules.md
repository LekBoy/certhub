# Módulos do InfraHub

O InfraHub é a plataforma de infraestrutura da BCA. Cada funcionalidade vive num **módulo**; hoje há um:
**CertHub** (assinatura de código e inventário de certificados).

## Como funcionam as permissões (duas camadas)

1. **Acesso ao módulo** (plataforma): «O Pedro pode entrar no CertHub?» Sim ou não. É a opção *Acesso ao módulo* do grupo.
   Sem acesso, o módulo não aparece no menu e todos os seus endereços (`/certhub/…`) e a API dão 403/401.
2. **Permissões dentro do módulo**: «Se entra, o que pode fazer?» (assinar, ver o histórico de todos, gerir o inventário…).
   Ter acesso não dá nenhuma por si só. E uma permissão do módulo **sem** o acesso não tem efeito.

A regra está num só sítio: `portal/backends.py` (`ModuleAccessBackend`) e `portal/middleware.py` (`ModuleAccessMiddleware`).
Os superadministradores têm sempre tudo, mas um módulo **desligado** (página *Módulos*) fica indisponível para toda a gente.

As permissões da plataforma (utilizadores, grupos, módulos, auditoria) não dependem de nenhum módulo.

## Criar um módulo novo

Lista de verificação. Cada ponto foi confirmado ao acrescentar um módulo de teste ao projeto.

1. **App Django** com os modelos e as vistas do módulo, e as URLs sob um prefixo próprio:
   acrescente-a a `INSTALLED_APPS` e a `path("servidores/", include("servidores.urls"))` em `config/urls.py`.
2. **Permissões** nos `Meta.permissions` de um modelo da app (ou no `PortalPermissions`), incluindo uma de **acesso**
   (ex.: `servidores.access_servidores`). As permissões da app são criadas sozinhas na `migrate`, mesmo que a app
   não seja uma das fixas (`portal.permissions.permission_app_labels`).
3. **Registo do módulo**, por exemplo em `servidores/module.py`, chamado no `ready()` da app:

   ```python
   from portal import modules
   from portal.modules import Module, NavItem

   SERVIDORES = Module(
       key="servidores", name="Servidores", description="Inventário de servidores.", icon="archive",
       url_prefix="/servidores/", home_url_name="servidores:list",
       image="img/modules/servidores.svg",   # opcional: ilustração do cartão (16:10); sem ela usa o ícone
       access_perm="servidores.access_servidores",
       nav=[NavItem("Lista", "servidores:list", "archive", "servidores.view_server")],
       permission_groups=[("Servidores", [
           ("servidores.view_server", "Ver servidores", "Lista e detalhe."),
           ("servidores.manage_server", "Gerir servidores", "Criar, editar e apagar."),
       ])],
       dashboard=None,              # opcional: request -> dict com os dados do bloco no Painel
       dashboard_template=None,     # opcional: ex.: "servidores/widget.html"
       expiry_items=None,           # opcional: () -> [ExpiryItem] para os avisos por e-mail
   )

   def register_all():
       modules.register(SERVIDORES)
   ```
4. **`makemigrations` e `migrate`.** O módulo passa a aparecer na página inicial (cartão), no seletor de módulos da barra lateral e no menu próprio (só para quem tem acesso),
   na matriz de permissões dos grupos (um cartão por módulo, com o «Acesso ao módulo»), na página **Módulos**
   (ligar e desligar) e, se tiver `dashboard`, na página inicial do módulo (`/<módulo>/`, com o item automático «Início» no menu).
   Na página inicial do InfraHub o módulo aparece como um cartão (imagem + nome); quem só tem um módulo entra diretamente nele. O grupo **Administradores** recebe as permissões do módulo;
   os grupos Assinantes e Auditores são só do CertHub.
5. **Ícones:** os do menu estão em `portal/icons.py`; acrescente lá os que precisar.
6. **CSS:** o Tailwind lê `./*/templates/**/*.html`, `./*/forms.py` e `./*/views.py`. Depois de criar páginas novas, corra `npm run build:css`.
7. **Vistas:** use `@login_required` e `@permission_required(..., raise_exception=True)`. O acesso ao módulo (e o módulo ligado)
   é verificado pelo `ModuleAccessMiddleware` para tudo o que estiver sob o `url_prefix`.
8. **APIs fora do prefixo** (como `/api/sign/`, que tem de ter um endereço estável) **não passam** por esse middleware:
   verifique à mão o acesso e se o módulo está ligado (ver `_token_user` em `signing/views.py`):
   `modules.user_can_access(user, modulo)`.
9. **Testes:** acesso, 403 sem acesso, acesso a outro módulo não dá acesso a este, módulo desligado.
   Não escreva testes que assumam que só existe um módulo.

## O que a plataforma ainda não generaliza

- A **gestão de utilizadores** conhece o CertHub: conta as assinaturas e não deixa apagar quem já assinou.
  Registos de outros módulos não impedem apagar um utilizador.
- Os **grupos base** (Assinantes, Auditores) são só do CertHub.
- O **CertHub** vive em parte dentro da app `portal` (certificados, tokens, histórico, definições e as suas permissões).
  Separá-lo só compensa quando houver mais módulos.

## Auditoria por módulo

Cada evento da auditoria (`AuditEvent`) tem um campo `module`. A página **Administração → Auditoria** filtra por
módulo, utilizador, ação e datas, tem um resumo por módulo e exporta CSV/JSON (também para o SIEM). Só se registam
**ações** (criar, editar, apagar, assinar, descarregar), não consultas, e não há apagamento automático.

Num módulo novo, registe sempre com o módulo explícito:

```python
from portal.audit import audit
audit(request, "server_created", server.name, "detalhe", module="servidores")
```

Fora de uma vista (sem `request`), use `portal.audit.record_event(user, ação, alvo, detalhe, ip, module=...)`.
Sem `module=`, o módulo deduz-se do prefixo conhecido ou do endereço (`url_prefix`); se nada coincidir, fica «Administração».

## Nome, imagem e ordem (definidos pelo administrador)

Em **Administração → Módulos** o administrador pode, para cada módulo e para a Administração: mudar o **nome**
(máx. 40 caracteres, único), trocar a **imagem** e mudar a **ordem** dos cartões. O `name` e o `image` do `Module`
são só os valores originais; o que se vê é o definido pelo administrador (`portal/presentation.py`).

- A imagem é guardada na base de dados (`ModuleState`), não em ficheiro. Aceita PNG, JPG e WebP (nunca SVG) até 1 MB;
  é validada, recortada a 16:10 e convertida para WebP 640×400 (remove metadados e conteúdo escondido).
- Um módulo novo aparece automaticamente na página Módulos, com o nome e a imagem originais.
- Requer o pacote `Pillow` (já em `requirements.txt`).

## Listagens

Todas as listagens são paginadas. Numa vista nova use `portal.pagination.paginate(request, queryset, por_página)`
(devolve a página e os filtros a manter nos links) e, no fim da tabela, `{% include "_pagination.html" with page=page keep=keep label="registos" %}`.
