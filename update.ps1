<#
  update.ps1 - atualiza o InfraHub no servidor. Abrir o PowerShell COMO ADMINISTRADOR, na pasta da aplicacao.

  .\update.ps1 -DryRun          mostra o que vem ai, sem alterar nada
  .\update.ps1                  atualiza
  Opcoes: -Force (repete os passos sem codigo novo) -NoRestart -Branch production -AppPool InfraHub
          -Url https://.../login/ (testa o site no fim) -BackupDir <pasta> -Keep 14 -PgDump <caminho do pg_dump.exe>

  Faz: verificacoes, copia de seguranca (base, .env, web.config), git (so avanco simples), pip, check, migrate,
  collectstatic, reinicio do application pool do IIS e teste. Regista em logs\update.log.
  Em falha NAO desfaz nada sozinho: diz o commit anterior e onde esta a copia.
  (Texto sem acentos de proposito: o Windows PowerShell 5 le mal acentos em ficheiros sem BOM.)
#>
[CmdletBinding()]
param(
    [string]$Branch = "production",
    [switch]$DryRun,
    [switch]$Force,
    [switch]$NoRestart,
    [string]$AppPool = "InfraHub",
    [string]$Url = "",
    [string]$BackupDir = "",
    [int]$Keep = 14,
    [string]$PgDump = ""
)

$ErrorActionPreference = "Stop"
Set-Location -LiteralPath $PSScriptRoot
New-Item -ItemType Directory -Force -Path "logs" | Out-Null
Start-Transcript -Path (Join-Path "logs" "update.log") -Append | Out-Null

function Say($m)  { Write-Host ""; Write-Host "==> $m" -ForegroundColor Cyan }
function Warn($m) { Write-Host "AVISO: $m" -ForegroundColor Yellow }
function Fail($m) { throw $m }

# corre um programa e falha se o codigo de saida nao for 0 (o stderr do git nao conta como erro)
function Run {
    param([string]$Exe, [string[]]$Arguments)
    $ErrorActionPreference = "Continue"
    & $Exe @Arguments
    if ($LASTEXITCODE -ne 0) { throw "'$Exe $($Arguments -join ' ')' terminou com o codigo $LASTEXITCODE" }
}
function Out-Of {
    param([string]$Exe, [string[]]$Arguments)
    $ErrorActionPreference = "Continue"
    $r = & $Exe @Arguments
    if ($LASTEXITCODE -ne 0) { throw "'$Exe $($Arguments -join ' ')' terminou com o codigo $LASTEXITCODE" }
    return ($r | Out-String).Trim()
}
function EnvVal([string]$name) {
    if (-not (Test-Path ".env")) { return "" }
    $line = Get-Content ".env" | Where-Object { $_ -match "^$name=" } | Select-Object -Last 1
    if (-not $line) { return "" }
    return (($line -replace "^$name=", "").Trim().Trim('"'))
}

$old = ""; $dest = ""; $falhou = $false
try {
    # ------------------------------------------------------------ verificacoes
    Say "Verificacoes"
    $py = if (Test-Path "venv\Scripts\python.exe") { "venv\Scripts\python.exe" }
          elseif (Test-Path "venv/bin/python") { "venv/bin/python" }
          else { Fail "Ambiente virtual (venv) nao encontrado." }
    if ($IsWindows -or $env:OS -eq "Windows_NT") {
        $admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        if (-not $admin) { Warn "Nao esta como Administrador: o reinicio do IIS pode falhar." }
    }

    $atual = Out-Of "git" @("rev-parse", "--abbrev-ref", "HEAD")
    if ($atual -ne $Branch) { Fail "Esta no branch '$atual' e o esperado e '$Branch' (use -Branch ... se for de proposito)." }
    $sujo = Out-Of "git" @("status", "--porcelain", "--untracked-files=no")
    if ($sujo) { Write-Host $sujo; Fail "Ha alteracoes locais em ficheiros do Git. Guarde-as (git stash) ou resolva-as antes de atualizar." }

    Run "git" @("fetch", "-q", "origin", $Branch)
    $old = Out-Of "git" @("rev-parse", "HEAD")
    $new = Out-Of "git" @("rev-parse", "origin/$Branch")
    if ($old -eq $new -and -not $Force) { Say "Ja esta atualizado ($($old.Substring(0,7)))."; return }
    & git merge-base --is-ancestor HEAD "origin/$Branch"
    if ($LASTEXITCODE -ne 0) { Fail "O servidor tem commits que nao estao no origin (divergencia). Nao e seguro avancar." }

    Say "A atualizar $($old.Substring(0,7)) -> $($new.Substring(0,7))"
    Run "git" @("log", "--oneline", "HEAD..origin/$Branch")
    Run "git" @("diff", "--stat", "HEAD", "origin/$Branch")
    if ($DryRun) { Say "(dry-run) nada foi alterado."; return }

    # ------------------------------------------------------------ copia de seguranca
    Say "Copia de seguranca"
    if (-not $BackupDir) { $BackupDir = Join-Path (Split-Path $PSScriptRoot -Parent) "infrahub-backups" }
    $dest = Join-Path $BackupDir (Get-Date -Format "yyyyMMdd-HHmmss")
    New-Item -ItemType Directory -Force -Path $dest | Out-Null
    Set-Content -Path (Join-Path $dest "commit.txt") -Value $old
    foreach ($f in ".env", "web.config") { if (Test-Path $f) { Copy-Item $f (Join-Path $dest "$f.bak") -Force } }
    if ((EnvVal "DB_ENGINE") -eq "postgresql") {
        if (-not $PgDump) {
            $c = Get-ChildItem "C:\Program Files\PostgreSQL\*\bin\pg_dump.exe" -ErrorAction SilentlyContinue |
                 Sort-Object { $_.Directory.Parent.Name -as [int] } | Select-Object -Last 1
            if ($c) { $PgDump = $c.FullName } else { $g = Get-Command pg_dump -ErrorAction SilentlyContinue; if ($g) { $PgDump = $g.Source } }
        }
        if (-not $PgDump) { Fail "pg_dump nao encontrado (use -PgDump ...). Sem copia da base nao atualizo." }
        $env:PGPASSWORD = EnvVal "DB_PASSWORD"
        try {
            Run $PgDump @("-h", (EnvVal "DB_HOST"), "-p", (EnvVal "DB_PORT"), "-U", (EnvVal "DB_USER"),
                          "-Fc", "-f", (Join-Path $dest "infrahub.dump"), (EnvVal "DB_NAME"))
        } finally { Remove-Item Env:PGPASSWORD -ErrorAction SilentlyContinue }
        Write-Host "Base PostgreSQL copiada para $(Join-Path $dest 'infrahub.dump')"
    } elseif (Test-Path "db.sqlite3") {
        Copy-Item "db.sqlite3" (Join-Path $dest "db.sqlite3") -Force; Write-Host "Base SQLite copiada."
    } else { Warn "Nenhuma base de dados encontrada para copiar." }
    # limpeza: guarda as $Keep mais recentes; so conta e so apaga pastas AAAAMMDD-HHMMSS
    Get-ChildItem $BackupDir -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^\d{8}-\d{6}$' } |
        Sort-Object Name -Descending | Select-Object -Skip $Keep | Remove-Item -Recurse -Force

    # ------------------------------------------------------------ atualizar
    Say "Codigo"
    Run "git" @("merge", "--ff-only", "origin/$Branch")
    & git diff --quiet $old $new -- web.config.example
    if ($LASTEXITCODE -ne 0) { Warn "web.config.example mudou: compare com o seu web.config (o Git nao lhe mexe)." }
    $ErrorActionPreference = "Continue"
    $chavesAntigas = @(& git show "${old}:.env.production.example" 2>$null | ForEach-Object { if ($_ -match '^([A-Z][A-Z0-9_]*)=') { $Matches[1] } })
    $chavesNovas   = @(Get-Content ".env.production.example" | ForEach-Object { if ($_ -match '^([A-Z][A-Z0-9_]*)=') { $Matches[1] } })
    $ErrorActionPreference = "Stop"
    foreach ($k in ($chavesNovas | Where-Object { $_ -notin $chavesAntigas })) {
        if (-not ((Test-Path ".env") -and (Select-String -Path ".env" -Pattern "^$k=" -Quiet))) { Warn "Variavel nova no modelo e em falta no .env: $k" }
    }

    Say "Dependencias"
    Run $py @("-m", "pip", "install", "-q", "-r", "requirements-prod.txt")
    Say "Verificacao, migracoes e ficheiros estaticos"
    Run $py @("manage.py", "check")
    Run $py @("manage.py", "migrate", "--noinput")
    Run $py @("manage.py", "collectstatic", "--noinput", "-v", "0")

    # ------------------------------------------------------------ reiniciar e testar
    if (-not $NoRestart) {
        Say "Reinicio do site (application pool $AppPool)"
        $appcmd = Join-Path $env:windir "System32\inetsrv\appcmd.exe"
        if ($env:windir -and (Test-Path $appcmd)) { Run $appcmd @("recycle", "apppool", "/apppool.name:$AppPool") }
        else { Warn "appcmd nao encontrado: reinicie o site a mao (iisreset)." }
    }
    if ($Url) {
        Say "Teste de $Url"
        $ok = $false
        foreach ($i in 1..6) {
            try { $code = (Invoke-WebRequest -Uri $Url -UseBasicParsing -TimeoutSec 20).StatusCode }
            catch { $code = if ($_.Exception.Response) { [int]$_.Exception.Response.StatusCode } else { 0 } }
            Write-Host "tentativa ${i}: HTTP $code"
            if ($code -eq 200) { $ok = $true; break }
            Start-Sleep -Seconds 5
        }
        if (-not $ok) { Fail "O site nao respondeu bem depois da atualizacao (ver logs\ e o Event Viewer)." }
    }
    Say "Concluido: $($new.Substring(0,7)). Copia de seguranca em $dest (commit anterior $($old.Substring(0,7)))."
}
catch {
    Write-Host ""; Write-Host "FALHOU: $($_.Exception.Message)" -ForegroundColor Red
    Write-Host "Nada foi desfeito automaticamente. Codigo anterior: $old | Copia de seguranca: $(if ($dest) { $dest } else { 'nenhuma' })"
    Write-Host "Para voltar ao codigo anterior:  git reset --hard $old   (e reinicie o site)."
    Write-Host "Se a migrate ja tinha corrido, restaure tambem a base de dados a partir da copia."
    $falhou = $true
}
finally { Stop-Transcript | Out-Null }
if ($falhou) { exit 1 }
