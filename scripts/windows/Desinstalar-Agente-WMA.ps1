<#
.SYNOPSIS
  Remove o agente de monitorização do SOC (Windows Monitoring Agent) deste computador.
  Pensado para correr por GPO, como SISTEMA, em cada computador do grupo de remoção.

.DESCRIPTION
  1. Só corre com privilégios de administrador (por GPO corre como SISTEMA).
  2. Para o serviço WindowsMonitoringAgent e ESPERA até ele parar (até 30 s). Se não parar, termina o processo do serviço.
  3. Apaga o registo do serviço (a mesma lógica do script do fornecedor, mas a esperar que desapareça).
  4. RENOMEIA a pasta do agente para «WindowsMonitoringAgent_removido_AAAAMMDD-HHMMSS» (não apaga: guarda os registos do agente).
     Com a pasta renomeada, o instalador e o relatório deixam de ver o agente como instalado.
  5. Apaga a marca do pacote do IIS (C:\ProgramData\WMA\iis_instalado.txt). O pacote do IIS não tem desinstalador do fornecedor,
     por isso o que ele instalou fica como está.
  6. Confirma no fim que o serviço e a pasta já não existem. Regista tudo em C:\ProgramData\WMA\instalacao.log.

  NUNCA REINICIA O COMPUTADOR (servidores incluídos). Este script não tem nenhum comando de reinício.
  Se o Windows deixar o serviço «marcado para apagar» (alguém o tem aberto), o log avisa; fica resolvido sozinho quando o
  processo fechar, sem reinício.

  IMPORTANTE: para a remoção ficar, o computador tem de SAIR do grupo de instalação do agente, senão a GPO de instalação
  volta a instalá-lo (ver docs/agente-gpo.md, secção «Remover o agente»).

  Com -Simular só regista no log o que faria, sem alterar nada.

  NAO TESTADO num Windows real: experimentar primeiro num computador de teste.
  Não pôr palavras-passe nem chaves neste ficheiro: a pasta da GPO (SYSVOL/NETLOGON) é legível por todos os utilizadores do domínio.
#>

param(
    # Teste: regista no log o que faria, mas não para nem apaga nem renomeia nada.
    [switch]$Simular
)

# ===================== AJUSTAR (normalmente não é preciso) =====================
$ServicoAgente = "WindowsMonitoringAgent"
$PastaAgente   = Join-Path $env:ProgramFiles "WindowsMonitoringAgent"
$EsperaMaxSeg  = 30      # tempo máximo a esperar que o serviço pare e desapareça
# ================================================================================

$ErrorActionPreference = "Stop"

$Base     = Join-Path $env:ProgramData "WMA"
$LogFile  = Join-Path $Base "instalacao.log"
$MarcaIIS = Join-Path $Base "iis_instalado.txt"

function Protect-Folder {
    # Pasta só para SISTEMA e Administradores (SIDs, independente do idioma do Windows).
    param([string]$Path)
    New-Item -ItemType Directory -Force -Path $Path | Out-Null
    & icacls.exe $Path /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Não foi possível proteger a pasta $Path (icacls código $LASTEXITCODE)." }
}

function Write-Log {
    param([string]$Mensagem)
    try {
        if ((Test-Path $LogFile) -and ((Get-Item $LogFile).Length -gt 1MB)) {
            Move-Item -Force $LogFile ($LogFile + ".old")
        }
        Add-Content -Path $LogFile -Value ((Get-Date).ToString("yyyy-MM-dd HH:mm:ss") + "  " + $Mensagem)
    } catch { }
}

function Wait-Ate {
    # Espera (até $Segundos) que a condição passe a verdadeira. Devolve $true/$false.
    param([scriptblock]$Condicao, [int]$Segundos)
    $limite = (Get-Date).AddSeconds($Segundos)
    while ((Get-Date) -lt $limite) {
        if (& $Condicao) { return $true }
        Start-Sleep -Seconds 1
    }
    return [bool](& $Condicao)
}

function Test-ServicoExiste { return [bool](Get-Service -Name $ServicoAgente -ErrorAction SilentlyContinue) }
function Test-ServicoParado {
    $s = Get-Service -Name $ServicoAgente -ErrorAction SilentlyContinue
    return ((-not $s) -or ($s.Status -eq "Stopped"))
}

function Stop-Agente {
    if (-not (Test-ServicoExiste)) { return }
    if (Test-ServicoParado) { Write-Log "[Remoção] O serviço já está parado."; return }

    # Guardar o PID antes de parar, para poder terminar o processo se o serviço não parar.
    $pidServico = 0
    $wmi = Get-CimInstance -ClassName Win32_Service -Filter "Name='$ServicoAgente'" -ErrorAction SilentlyContinue
    if ($wmi) { $pidServico = [int]$wmi.ProcessId }

    if ($Simular) { Write-Log "[Remoção] SIMULAÇÃO: pararia o serviço $ServicoAgente (PID $pidServico)."; return }

    Write-Log "[Remoção] A parar o serviço $ServicoAgente."
    try { Stop-Service -Name $ServicoAgente -Force -ErrorAction Stop } catch { Write-Log "[Remoção] Stop-Service: $($_.Exception.Message)" }

    if (-not (Wait-Ate -Condicao { Test-ServicoParado } -Segundos $EsperaMaxSeg)) {
        if ($pidServico -gt 0) {
            Write-Log "[Remoção] O serviço não parou em $EsperaMaxSeg s: a terminar o processo $pidServico."
            Stop-Process -Id $pidServico -Force -ErrorAction SilentlyContinue
            Wait-Ate -Condicao { Test-ServicoParado } -Segundos 10 | Out-Null
        }
    }
    if (Test-ServicoParado) { Write-Log "[Remoção] Serviço parado." } else { Write-Log "[Remoção] AVISO: o serviço continua a correr." }
}

function Remove-ServicoAgente {
    if (-not (Test-ServicoExiste)) { return }
    if ($Simular) { Write-Log "[Remoção] SIMULAÇÃO: apagaria o registo do serviço $ServicoAgente."; return }

    Write-Log "[Remoção] A apagar o registo do serviço."
    & sc.exe delete $ServicoAgente | Out-Null
    $codigo = $LASTEXITCODE
    if ($codigo -ne 0 -and $codigo -ne 1060 -and $codigo -ne 1072) {
        Write-Log "[Remoção] AVISO: sc delete terminou com o código $codigo."
    }
    if (Wait-Ate -Condicao { -not (Test-ServicoExiste) } -Segundos $EsperaMaxSeg) {
        Write-Log "[Remoção] Registo do serviço apagado."
    } else {
        Write-Log "[Remoção] AVISO: o serviço ficou «marcado para apagar» (algo ainda o tem aberto). Completa-se sozinho quando fechar; não é preciso reiniciar."
    }
}

function Rename-PastaAgente {
    if (-not (Test-Path $PastaAgente)) { return }
    $novoNome = (Split-Path $PastaAgente -Leaf) + "_removido_" + (Get-Date).ToString("yyyyMMdd-HHmmss")
    if ($Simular) { Write-Log "[Remoção] SIMULAÇÃO: renomearia $PastaAgente para $novoNome."; return }

    for ($i = 1; $i -le 5; $i++) {
        try {
            Rename-Item -Path $PastaAgente -NewName $novoNome -ErrorAction Stop
            Write-Log "[Remoção] Pasta renomeada para $novoNome."
            return
        } catch {
            Write-Log "[Remoção] Tentativa $i de renomear a pasta falhou: $($_.Exception.Message)"
            Start-Sleep -Seconds 5
        }
    }
    Write-Log "[Remoção] ERRO: não foi possível renomear a pasta $PastaAgente."
}

# ----------------------------- Principal -----------------------------
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    exit 0   # sem privilégios de administrador: não faz nada
}

# Mesmo mutex do instalador: nunca instala e remove ao mesmo tempo.
$mutex = New-Object System.Threading.Mutex($false, "Global\WMA_Instalacao")
if (-not $mutex.WaitOne(0)) { exit 0 }
try {
    Protect-Folder $Base

    $temServico = Test-ServicoExiste
    $temPasta   = Test-Path $PastaAgente
    if (-not $temServico -and -not $temPasta) {
        Write-Log "[Remoção] Agente não encontrado (sem serviço e sem pasta). Nada a remover."
    } else {
        Write-Log "[Remoção] A remover o agente (serviço: $temServico, pasta: $temPasta)."
        Stop-Agente
        Remove-ServicoAgente
        Rename-PastaAgente
    }

    # A marca do pacote do IIS sai sempre, para um futuro reinstalar voltar a instalar o pacote do IIS.
    if (Test-Path $MarcaIIS) {
        if ($Simular) { Write-Log "[Remoção] SIMULAÇÃO: apagaria $MarcaIIS." }
        else { Remove-Item -Path $MarcaIIS -Force; Write-Log "[Remoção] Marca do pacote do IIS apagada." }
    }

    if ($Simular) {
        Write-Log "[Remoção] SIMULAÇÃO terminada. Não foi alterado nada."
    } else {
        $servicoOk = -not (Test-ServicoExiste)
        $pastaOk   = -not (Test-Path $PastaAgente)
        if ($servicoOk -and $pastaOk) {
            Write-Log "[Remoção] Agente removido. Nenhum reinício foi feito."
        } else {
            Write-Log "[Remoção] ERRO: remoção incompleta (serviço removido: $servicoOk; pasta removida: $pastaOk)."
            exit 1
        }
    }
} catch {
    Write-Log "[Remoção] ERRO: $($_.Exception.Message)"
    exit 1
} finally {
    $mutex.ReleaseMutex()
    $mutex.Dispose()
}
