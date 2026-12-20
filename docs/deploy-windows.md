# Deploy em produção: Windows Server + IIS + PostgreSQL

Branch: `production`. Ordem: preparar a máquina → PostgreSQL → aplicação → IIS → DigiCert → testar.

## 1. Software na VM
IIS (`Install-WindowsFeature -Name Web-Server -IncludeManagementTools`), Python 3.13 (64 bits, **para todos os utilizadores**, com PATH), Git,
Windows SDK (só "Signing Tools for Desktop Apps"), HttpPlatformHandler 1.2 (depois `iisreset`), PostgreSQL 17 e,
quando houver certificado emitido, o DigiCert Software Trust Manager (`smctl`).

## 2. PostgreSQL
No pgAdmin (Query Tool, ligado à base `postgres`), uma instrução de cada vez:

```sql
CREATE ROLE infrahub WITH LOGIN PASSWORD '<palavra-passe-forte>';
CREATE DATABASE infrahub OWNER infrahub ENCODING 'UTF8';
```

## 3. Aplicação
```powershell
git clone -b production https://github.com/LekBoy/certhub.git C:\infrahub
cd C:\infrahub
python -m venv venv
venv\Scripts\pip install -r requirements-prod.txt
mkdir logs, secrets
copy .env.production.example .env   # preencher os <...>. O .env nunca vem do Git; gere uma DJANGO_SECRET_KEY nova
copy web.config.example web.config   # ajustar caminhos e HTTP/HTTPS (ver abaixo); também nunca vem do Git
venv\Scripts\python manage.py migrate
venv\Scripts\python manage.py createsuperuser
venv\Scripts\python manage.py collectstatic --noinput
```

`.env` mínimo de produção:

```
DJANGO_SECRET_KEY=<aleatório longo>
DJANGO_ALLOWED_HOSTS=infrahub.empresa.pt,localhost
DJANGO_CSRF_TRUSTED_ORIGINS=https://infrahub.empresa.pt
DB_ENGINE=postgresql
DB_PASSWORD=<palavra-passe do utilizador infrahub>
SIGNTOOL_PATH=C:\Program Files (x86)\Windows Kits\10\bin\10.0.28000.0\x64\signtool.exe
```
Não defina `DJANGO_DEBUG` (com `DJANGO_DEBUG=1` a aplicação mostra erros detalhados). Nunca reutilize a chave secreta de desenvolvimento. O `.env` só deve ser legível pela conta do Application Pool e pelos administradores.

Teste a aplicação sozinha antes do IIS:
`venv\Scripts\waitress-serve --listen=127.0.0.1:8000 config.wsgi:application` → http://127.0.0.1:8000

## 4. IIS
1. Application Pool `InfraHub`: *No Managed Code*; **Identity** = a conta que vai usar o DigiCert; **Load User Profile = True**.
2. Site apontando para `C:\infrahub` (o `web.config` já vem no repositório) com o Application Pool `InfraHub`.
3. Binding **https (443)** com um certificado do servidor. Não crie binding http, ou use URL Rewrite para redirecionar para https.
4. Permissões: a conta do pool com *Modificar* em `C:\infrahub\logs` e *Ler* no resto, em `secrets` e no `.env`.

O `web.config` (criado a partir de `web.config.example`) arranca o waitress em `127.0.0.1` (porta interna), com limite de upload de 200 MB e timeout de 10 minutos.

## 5. DigiCert (quando o certificado estiver emitido)
Com **a mesma conta do Application Pool** (a loja de certificados é por utilizador): definir `SM_HOST`, `SM_API_KEY`,
`SM_CLIENT_CERT_FILE`, `SM_CLIENT_CERT_PASSWORD` no `.env`, e correr `smctl healthcheck` e `smctl windows certsync`.
Ver `docs/digicert-keylocker.md`.

## 6. Atualizar para uma nova versão

No PowerShell, **como Administrador**, na pasta da aplicação (`C:\certhub`):

```powershell
.\update.ps1 -DryRun        # mostra o que vem aí, sem alterar nada
.\update.ps1                # atualiza
.\update.ps1 -Url https://infrahubbca.bca.cv/login/    # e testa o site no fim
```
Se o Windows recusar o script (política de execução): `powershell -ExecutionPolicy Bypass -File .\update.ps1`.

O script: confirma que está no branch `production` e sem alterações locais, **faz a cópia de segurança** (base de dados,
`.env` e `web.config`, em `..\infrahub-backups\AAAAMMDD-HHMMSS`, guardando as 14 mais recentes), traz o código só
se for um avanço simples (`--ff-only`), instala as dependências, corre `check`, `migrate` e `collectstatic`, e recicla
o application pool do IIS. Avisa se o `web.config.example` mudou ou se há variáveis novas no `.env.production.example`
que faltem no seu `.env`. Fica registado em `logs\update.log`. O código de saída é 0 em sucesso e 1 em falha.

Opções: `-Force` (repete os passos mesmo sem código novo), `-NoRestart`, `-Branch`, `-AppPool` (por defeito `InfraHub`),
`-Url`, `-BackupDir`, `-Keep` (cópias a guardar, 14), `-PgDump` (caminho do `pg_dump.exe`, se não estiver em `C:\Program Files\PostgreSQL`).

**Se falhar a meio**, o script **não desfaz nada sozinho** e diz o que fazer: voltar ao código anterior com
`git reset --hard <commit anterior>` e reiniciar o site. Se a `migrate` já tinha corrido, restaure também a base:
`pg_restore -c -d infrahub infrahub.dump` (com o `pg_restore` do PostgreSQL), a partir da cópia.

Na primeira vez, o `update.ps1` só existe depois de um `git pull` normal; a partir daí use o script.
Se a empresa impuser `AllSigned` por GPO, o script tem de estar assinado (pode assiná-lo no InfraHub); como um ficheiro
assinado passa a ser «alterado» para o Git, nesse caso mantenha-o fora do controlo (`git update-index --skip-worktree update.ps1`).

## Verificação
`venv\Scripts\python manage.py check --deploy` (os avisos de HSTS preload/subdomínios são opcionais).
Erros 500/502: ver `C:\infrahub\logs\waitress.log` e o Event Viewer.
