<#
.SYNOPSIS
  Recolhe o estado do agente de monitorização e os programas instalados neste servidor e envia-os ao InfraHub.

.DESCRIPTION
  Corre como SISTEMA, numa tarefa diária da GPO. Só LÊ informação local e envia-a por HTTPS ao InfraHub
  (POST /api/servers/report/). Não instala, não altera e não executa nada recebido do InfraHub.
  Não usa Win32_Product (lento e pode disparar reparações de instaladores): lê as chaves de desinstalação do registo.

  -Simular   mostra o relatório (JSON) no ecrã e NÃO envia.
  -SemEspera não faz a pausa aleatória inicial (para testes manuais).
#>
[CmdletBinding()]
param(
    [switch]$Simular,
    [switch]$SemEspera
)

# ======================= CONFIGURAÇÃO (editar antes de assinar e distribuir) =======================
$Url   = "https://AJUSTAR-ENDERECO-DO-INFRAHUB/api/servers/report/"
# Token SÓ de relatórios (python manage.py servidores_token). O script fica na GPO, legível por computadores do
# domínio: este token não lê nem assina nada, e o InfraHub ainda confirma o nome e o IP do servidor.
$Token = "AJUSTAR-TOKEN"
$PastaAgente   = "C:\Program Files\WindowsMonitoringAgent"
$ServicoAgente = "WindowsMonitoringAgent"
$PausaMaximaSeg = 900   # pausa aleatória (0 a 15 min) para os servidores não enviarem todos ao mesmo tempo
# ===================================================================================================

$ErrorActionPreference = "Stop"
$Pasta = Join-Path $env:ProgramData "InfraHubReport"
$Log = Join-Path $Pasta "relatorio.log"

function Write-Log([string]$msg) {
    $linha = "{0:yyyy-MM-dd HH:mm:ss}  {1}" -f (Get-Date), $msg
    try {
        if (-not (Test-Path $Pasta)) { New-Item -ItemType Directory -Path $Pasta -Force | Out-Null }
        Add-Content -Path $Log -Value $linha -Encoding UTF8
        if ((Get-Item $Log).Length -gt 1MB) { Move-Item $Log "$Log.old" -Force }
    } catch { }
    Write-Host $linha
}

function Get-Programas {
    $itens = @{}
    function Add-Entradas([string]$caminho, [string]$ambito) {
        foreach ($k in (Get-ChildItem -Path $caminho -ErrorAction SilentlyContinue)) {
            $p = Get-ItemProperty -Path $k.PSPath -ErrorAction SilentlyContinue
            if (-not $p -or -not $p.DisplayName) { continue }
            if ($p.SystemComponent -eq 1) { continue }               # componentes ocultos
            if ($p.ParentKeyName) { continue }                        # atualizações (subitens de outro programa)
            if ($p.DisplayName -match '^(Update for|Security Update|Hotfix) .*KB\d+') { continue }
            $itens["$($p.DisplayName)|$ambito"] = [ordered]@{
                name = [string]$p.DisplayName; version = [string]$p.DisplayVersion
                publisher = [string]$p.Publisher; install_date = [string]$p.InstallDate; scope = $ambito
            }
        }
    }
    Add-Entradas "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall" "machine"
    Add-Entradas "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall" "machine"
    # instalações por utilizador: só dos perfis cujo registo já está carregado (utilizadores com sessão)
    foreach ($h in (Get-ChildItem Registry::HKEY_USERS -ErrorAction SilentlyContinue)) {
        if ($h.PSChildName -match '^S-1-5-21-[\d-]+$') {
            Add-Entradas "Registry::HKEY_USERS\$($h.PSChildName)\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall" "user"
        }
    }
    return @($itens.Values | Sort-Object { $_.name })
}

function Get-EstadoAgente {
    $versao = ""
    $ficheiro = Join-Path $PastaAgente "WindowsMonitoringAgent_Version.txt"
    if (Test-Path $ficheiro) { $versao = (Get-Content $ficheiro -TotalCount 1).Trim() }
    $svc = Get-Service -Name $ServicoAgente -ErrorAction SilentlyContinue
    return [ordered]@{
        installed = [bool]($svc -or $versao)
        version   = $versao
        running   = [bool]($svc -and $svc.Status -eq "Running")
    }
}

try {
    $os = (Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue).Caption
    $relatorio = [ordered]@{
        hostname = $env:COMPUTERNAME.ToLowerInvariant()
        os       = [string]$os
        agent    = Get-EstadoAgente
        has_iis  = [bool](Get-Service -Name W3SVC -ErrorAction SilentlyContinue)
        programs = @(Get-Programas)
    }
    $json = $relatorio | ConvertTo-Json -Depth 5 -Compress

    if ($relatorio.programs.Count -eq 0) {
        # uma lista vazia marcaria tudo como «removido»: um servidor real tem sempre programas, por isso é falha de leitura
        Write-Log "ERRO: não foi possível ler os programas instalados. Nada enviado."
        exit 3
    }

    if ($Simular) {
        $relatorio | ConvertTo-Json -Depth 5
        Write-Log "Simulação: $($relatorio.programs.Count) programas. Nada foi enviado."
        exit 0
    }
    if ($Url -like "*AJUSTAR*" -or $Token -like "AJUSTAR*") {
        Write-Log "ERRO: o script não está configurado (URL e token). Nada enviado."
        exit 2
    }
    if (-not $SemEspera -and $PausaMaximaSeg -gt 0) { Start-Sleep -Seconds (Get-Random -Maximum $PausaMaximaSeg) }

    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $corpo = [Text.Encoding]::UTF8.GetBytes($json)
    $ok = $false
    foreach ($tentativa in 1..3) {
        try {
            $r = Invoke-RestMethod -Uri $Url -Method Post -Body $corpo -ContentType "application/json; charset=utf-8" `
                -Headers @{ Authorization = "Bearer $Token" } -TimeoutSec 60 -UseBasicParsing
            Write-Log ("Enviado: {0} programas. Mudanças: instalados {1}, removidos {2}, versão alterada {3}." -f `
                $relatorio.programs.Count, $r.changes.installed, $r.changes.removed, $r.changes.updated)
            $ok = $true; break
        } catch {
            $estado = ""
            if ($_.Exception.Response) { $estado = " (HTTP $([int]$_.Exception.Response.StatusCode))" }
            Write-Log "Tentativa $tentativa falhou$estado : $($_.Exception.Message)"
            if ($tentativa -lt 3) { Start-Sleep -Seconds (30 * $tentativa) }
        }
    }
    if (-not $ok) { exit 1 }
} catch {
    Write-Log "ERRO: $($_.Exception.Message)"
    exit 1
}
