<#
.SYNOPSIS
  Procura vulnerabilidades conhecidas nas bibliotecas Python instaladas no ambiente virtual do InfraHub (pip-audit).

.DESCRIPTION
  Correr em C:\certhub, como Administrador (precisa de acesso à internet para consultar a base de vulnerabilidades do PyPI).
  O pip-audit é instalado num ambiente à parte (.audit-venv) para não acrescentar pacotes ao ambiente de produção.
  Só LÊ o ambiente do InfraHub: não instala nem altera nada nele. Sai com código 1 se encontrar vulnerabilidades.
  NOTA: este script ainda não foi executado nem verificado em PowerShell (foi escrito sem acesso a um). Se falhar, diga-o.

.EXAMPLE
  .\scripts\windows\Audit-Dependencies.ps1
#>
[CmdletBinding()]
param(
    [string] $Root = (Split-Path -Parent (Split-Path -Parent $PSScriptRoot))
)
$ErrorActionPreference = "Stop"
Set-Location $Root

$prodPython = Join-Path $Root "venv\Scripts\python.exe"
if (-not (Test-Path $prodPython)) { throw "Não encontro $prodPython (ambiente virtual do InfraHub)." }
$sitePackages = Join-Path $Root "venv\Lib\site-packages"

$auditVenv = Join-Path $Root ".audit-venv"
$auditPython = Join-Path $auditVenv "Scripts\python.exe"
if (-not (Test-Path $auditPython)) {
    Write-Host "A criar o ambiente da ferramenta de auditoria (só da primeira vez)..."
    & $prodPython -m venv $auditVenv
    if ($LASTEXITCODE -ne 0) { throw "Falhou a criação de $auditVenv" }
}
& $auditPython -m pip install -q --upgrade pip-audit
if ($LASTEXITCODE -ne 0) { throw "Falhou a instalação do pip-audit (sem acesso à internet?)." }

Write-Host "A procurar vulnerabilidades em $sitePackages ..."
& $auditPython -m pip_audit --path $sitePackages
$code = $LASTEXITCODE
if ($code -eq 0) { Write-Host "Nenhuma vulnerabilidade conhecida." -ForegroundColor Green }
else { Write-Host "Foram encontradas vulnerabilidades: veja a lista acima e atualize os pacotes indicados (docs/seguranca.md)." -ForegroundColor Yellow }
exit $code
