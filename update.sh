#!/usr/bin/env bash
# update.sh - atualiza o InfraHub no servidor (Git Bash, como Administrador). Uso:
#   bash update.sh [--dry-run] [--force] [--no-restart] [--branch=production]
# Faz: verificações, cópia de segurança, git pull (só avanço), pip, migrate, collectstatic, reinício do site e teste.
# Variáveis opcionais: APP_POOL (InfraHub), INFRAHUB_URL (endereço a testar no fim), BACKUP_DIR (../infrahub-backups),
# KEEP_BACKUPS (14), PG_DUMP (caminho do pg_dump), PYTHON (caminho do python do venv).
set -Eeuo pipefail

BRANCH="production"; DRY=0; FORCE=0; RESTART=1
APP_POOL="${APP_POOL:-InfraHub}"; URL="${INFRAHUB_URL:-}"
BACKUP_DIR="${BACKUP_DIR:-../infrahub-backups}"; KEEP="${KEEP_BACKUPS:-14}"
for a in "$@"; do
  case "$a" in
    --dry-run) DRY=1 ;; --force) FORCE=1 ;; --no-restart) RESTART=0 ;; --branch=*) BRANCH="${a#*=}" ;;
    -h|--help) sed -n '2,6p' "$0"; exit 0 ;;
    *) echo "Opção desconhecida: $a"; exit 2 ;;
  esac
done

cd "$(dirname "$0")"
mkdir -p logs
exec > >(tee -a logs/update.log) 2>&1

say()  { printf '\n==> %s\n' "$*"; }
warn() { printf 'AVISO: %s\n' "$*"; }
die()  { printf 'ERRO: %s\n' "$*"; exit 1; }
OLD=""; DEST=""
on_error() {
  printf '\nFALHOU (linha %s). Nada foi desfeito automaticamente.\n' "$1"
  printf 'Código anterior: %s | Cópia de segurança: %s\n' "${OLD:-?}" "${DEST:-nenhuma}"
  printf 'Para voltar ao código anterior:  git reset --hard %s  (e reinicie o site).\n' "${OLD:-?}"
  printf 'Se a migrate já tinha corrido, restaure também a base de dados a partir da cópia.\n'
}
trap 'on_error $LINENO' ERR

envval() { grep -E "^$1=" .env 2>/dev/null | tail -1 | cut -d= -f2- | tr -d '\r' | sed -e 's/^"//' -e 's/"$//' || true; }

# ---------------------------------------------------------------- verificações
say "Verificações"
if [ -n "${PYTHON:-}" ]; then PY="$PYTHON"
elif [ -x venv/Scripts/python.exe ]; then PY="venv/Scripts/python.exe"
elif [ -x venv/bin/python ]; then PY="venv/bin/python"
else die "Ambiente virtual (venv) não encontrado."; fi
case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*)
  net session >/dev/null 2>&1 || warn "Não parece estar como Administrador: o reinício do IIS pode falhar." ;; esac

ATUAL="$(git rev-parse --abbrev-ref HEAD)"
[ "$ATUAL" = "$BRANCH" ] || die "Está no branch '$ATUAL' e o esperado é '$BRANCH' (use --branch=... se for de propósito)."
if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
  git status --short --untracked-files=no
  die "Há alterações locais em ficheiros do Git. Guarde-as (git stash) ou resolva-as antes de atualizar."
fi
git fetch -q origin "$BRANCH"
OLD="$(git rev-parse HEAD)"; NEW="$(git rev-parse "origin/$BRANCH")"
if [ "$OLD" = "$NEW" ] && [ "$FORCE" -eq 0 ]; then say "Já está atualizado (${OLD:0:7})."; exit 0; fi
git merge-base --is-ancestor HEAD "origin/$BRANCH" || die "O servidor tem commits que não estão no origin (divergência). Não é seguro avançar."
say "A atualizar ${OLD:0:7} -> ${NEW:0:7}"
git log --oneline "HEAD..origin/$BRANCH"
git diff --stat HEAD "origin/$BRANCH" | tail -n 15
if [ "$DRY" -eq 1 ]; then say "(dry-run) nada foi alterado."; exit 0; fi

# ---------------------------------------------------------------- cópia de segurança
say "Cópia de segurança"
DEST="$BACKUP_DIR/$(date +%Y%m%d-%H%M%S)"; mkdir -p "$DEST"
echo "$OLD" > "$DEST/commit.txt"
cp -f .env "$DEST/env.bak" 2>/dev/null || warn ".env não encontrado."
cp -f web.config "$DEST/web.config.bak" 2>/dev/null || true
if [ "$(envval DB_ENGINE)" = "postgresql" ]; then
  PG_DUMP="${PG_DUMP:-$(ls -1 /c/Program\ Files/PostgreSQL/*/bin/pg_dump.exe 2>/dev/null | sort -V | tail -1 || true)}"
  [ -n "$PG_DUMP" ] || PG_DUMP="$(command -v pg_dump || true)"
  [ -n "$PG_DUMP" ] || die "pg_dump não encontrado (defina PG_DUMP=...). Sem cópia da base não atualizo."
  PGPASSWORD="$(envval DB_PASSWORD)" "$PG_DUMP" -h "$(envval DB_HOST)" -p "$(envval DB_PORT)" -U "$(envval DB_USER)" \
    -Fc -f "$DEST/infrahub.dump" "$(envval DB_NAME)"
  echo "Base PostgreSQL copiada para $DEST/infrahub.dump"
elif [ -f db.sqlite3 ]; then cp -f db.sqlite3 "$DEST/db.sqlite3"; echo "Base SQLite copiada."
else warn "Nenhuma base de dados encontrada para copiar."; fi
# limpeza: guarda as KEEP mais recentes; só conta e só apaga pastas com nome AAAAMMDD-HHMMSS (nada mais é tocado)
for d in $(ls -1 "$BACKUP_DIR" 2>/dev/null | grep -E '^[0-9]{8}-[0-9]{6}$' | sort | head -n "-$KEEP" || true); do
  rm -rf "${BACKUP_DIR:?}/$d"
done

# ---------------------------------------------------------------- atualizar
say "Código"
git merge --ff-only "origin/$BRANCH"
if ! git diff --quiet "$OLD" "$NEW" -- web.config.example; then
  warn "web.config.example mudou: compare com o seu web.config (o Git não lhe mexe)."
fi
novas="$(comm -13 <(git show "$OLD:.env.production.example" 2>/dev/null | grep -oE '^[A-Z][A-Z0-9_]*=' | sort -u) \
                  <(grep -oE '^[A-Z][A-Z0-9_]*=' .env.production.example | sort -u) || true)"
for k in $novas; do grep -qE "^$k" .env 2>/dev/null || warn "Variável nova no modelo e em falta no .env: ${k%=}"; done

say "Dependências"
"$PY" -m pip install -q -r requirements-prod.txt
say "Verificação, migrações e ficheiros estáticos"
"$PY" manage.py check
"$PY" manage.py migrate --noinput
"$PY" manage.py collectstatic --noinput -v0

# ---------------------------------------------------------------- reiniciar e testar
if [ "$RESTART" -eq 1 ]; then
  say "Reinício do site (application pool $APP_POOL)"
  APPCMD="/c/Windows/System32/inetsrv/appcmd.exe"
  if [ -x "$APPCMD" ]; then MSYS_NO_PATHCONV=1 "$APPCMD" recycle apppool "/apppool.name:$APP_POOL"
  else warn "appcmd não encontrado: reinicie o site à mão (iisreset)."; fi
fi
if [ -n "$URL" ]; then
  say "Teste de $URL"
  CURL="/c/Windows/System32/curl.exe"; [ -x "$CURL" ] || CURL="curl"    # curl.exe do Windows usa a loja de certificados
  ok=0
  for i in 1 2 3 4 5 6; do
    code="$("$CURL" -s -o /dev/null -w '%{http_code}' --max-time 20 "$URL" || true)"
    echo "tentativa $i: HTTP $code"
    case "$code" in 200|302) ok=1; break ;; esac
    sleep 5
  done
  [ "$ok" -eq 1 ] || die "O site não respondeu bem depois da atualização (ver logs\\ e o Event Viewer)."
fi
say "Concluído: ${NEW:0:7}. Cópia de segurança em $DEST (commit anterior ${OLD:0:7})."
