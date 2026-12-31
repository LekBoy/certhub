<#
.SYNOPSIS
  Remove o agente de monitorização do SOC deste computador: o Windows Monitoring Agent (com o desinstalador DO FORNECEDOR) e, nos servidores com IIS, o Windows Monitoring Extended Agent.
  Pensado para correr por GPO, como SISTEMA, em cada computador do grupo de remoção.

.DESCRIPTION
  1. Só corre com privilégios de administrador (por GPO corre como SISTEMA).
  2. Se nenhum dos agentes está instalado (sem serviços e sem pastas), só limpa as marcas e termina.
  3. Copia o pacote .zip da partilha (o mesmo do instalador) para uma pasta local só de administradores.
  4. CONFIRMA O HASH SHA-256 do pacote. Se não coincidir, não corre nada.
  5. Extrai o pacote (com proteção contra caminhos maliciosos no zip) e procura nele comandos de reinício. Se houver, NÃO corre.
  6. Corre o desinstalador do fornecedor (Uninstall-Monitoring-Service.ps1). Se o fornecedor o alterar, basta trocar o pacote
     na partilha e atualizar $HashPacote: a lógica da remoção vem do pacote, não deste script.
  7. Depois do fornecedor, rede de segurança deste script:
     - espera que o serviço pare e desapareça (o do fornecedor só espera 1 s); se o serviço continuar, termina o processo;
     - RENOMEIA a pasta do agente para «WindowsMonitoringAgent_removido_AAAAMMDD-HHMMSS» (não apaga: guarda os registos), para o
       instalador e o relatório deixarem de ver o agente como instalado.
  8. Em servidores com o agente do IIS («Windows Monitoring Extended Agent»), remove-o a seguir ao agente base. Este não tem
     desinstalador do fornecedor: o script para o serviço, apaga-o e RENOMEIA a pasta do programa. A pasta de dados e registos
     (C:\ProgramData\WindowsMonitoringExtendedAgent) fica como está. Depois apaga a marca do pacote do IIS.
  9. Desativa neste computador a tarefa agendada de instalação («Instalar agente SOC»). A GPO de instalação não apaga uma tarefa que já
     criou, e ela reinstalaria o agente no gatilho seguinte. A tarefa fica desativada, não apagada.
 10. Confirma no fim que os serviços e as pastas já não existem. Regista tudo em C:\ProgramData\WMA\instalacao.log.

  NUNCA REINICIA O COMPUTADOR (servidores incluídos). Este script não tem nenhum comando de reinício, e recusa correr um pacote que tenha.
  O código de saída 3010 («reinício pendente») conta como sucesso; o reinício fica para quando o administrador decidir.

  IMPORTANTE: para a remoção ficar, o computador tem de SAIR do grupo de instalação do agente (ver docs/agente-gpo.md, secção 9).

  Com -Simular faz tudo até ao fim exceto correr o desinstalador e alterar o computador.

  NAO TESTADO num Windows real: experimentar primeiro num computador de teste.
  Não pôr palavras-passe nem chaves neste ficheiro: a pasta da GPO (SYSVOL/NETLOGON) é legível por todos os utilizadores do domínio.
#>

param(
    # Teste: copia, confirma o hash, extrai e procura o desinstalador, mas NÃO o corre nem altera nada no computador.
    [switch]$Simular,
    # Teste: usar outra pasta em vez de $Partilha (por exemplo uma pasta local com o zip).
    [string]$PartilhaAlternativa
)

# ===================== AJUSTAR =====================
# Os três primeiros são os MESMOS valores do script de instalação (é o mesmo pacote).
$Partilha      = "\\SERVIDORFICHEIROS\Agente$"        # partilha só de leitura para Domain Computers
$Pacote        = "WMA_Installation_Bundle.zip"         # nome do .zip dentro da partilha
$HashPacote    = "COLE_AQUI_O_SHA256_DO_PACOTE"        # Get-FileHash .\WMA_Installation_Bundle.zip -Algorithm SHA256
$Desinstalador = "Uninstall-Monitoring-Service.ps1"    # nome do desinstalador do fornecedor dentro do pacote

$ServicoAgente = "WindowsMonitoringAgent"
$PastaAgente   = Join-Path $env:ProgramFiles "WindowsMonitoringAgent"
$ServicoIIS    = "Windows Monitoring Extended Agent"  # o nome do serviço tem espaços
$PastaIIS      = Join-Path $env:ProgramFiles "WindowsMonitoringExtendedAgent"
$TarefaInstalacao = "Instalar agente SOC"            # tarefa criada pela GPO de instalação; é desativada neste computador
$EsperaMaxSeg  = 30      # tempo máximo a esperar que o serviço pare e desapareça

# Verificação de reinício: deixar $false. Só passar a $true depois de rever À MÃO os ficheiros apontados no log.
$IgnorarVerificacaoReinicio = $false
# ====================================================

$ErrorActionPreference = "Stop"
if ($PartilhaAlternativa) { $Partilha = $PartilhaAlternativa }

$Base     = Join-Path $env:ProgramData "WMA"
$Staging  = Join-Path $Base "staging"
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

function Expand-ZipSeguro {
    # Extrai o zip e recusa entradas que saiam da pasta de destino (zip-slip).
    param([string]$ZipPath, [string]$Destino)
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [System.IO.Compression.ZipFile]::OpenRead($ZipPath)
    try {
        $sep  = [string][System.IO.Path]::DirectorySeparatorChar
        $raiz = [System.IO.Path]::GetFullPath($Destino).TrimEnd('\', '/') + $sep
        foreach ($e in $zip.Entries) {
            $alvo = [System.IO.Path]::GetFullPath((Join-Path $Destino $e.FullName))
            if (-not $alvo.StartsWith($raiz, [StringComparison]::OrdinalIgnoreCase)) {
                throw "Entrada inválida no zip: $($e.FullName)"
            }
            if ($e.FullName.EndsWith("/") -or $e.FullName.EndsWith("\")) {
                New-Item -ItemType Directory -Force -Path $alvo | Out-Null
                continue
            }
            New-Item -ItemType Directory -Force -Path (Split-Path $alvo) | Out-Null
            [System.IO.Compression.ZipFileExtensions]::ExtractToFile($e, $alvo, $true)
        }
    } finally { $zip.Dispose() }
}

function Find-ComandosDeReinicio {
    # Procura nos ficheiros de script do pacote comandos que reiniciam ou desligam a máquina.
    param([string]$Pasta)
    $padrao = 'Restart-Computer|Stop-Computer|\bshutdown(\.exe)?\b|Win32Shutdown|\s-Restart\b'
    Get-ChildItem -Path $Pasta -Recurse -File -Include *.ps1, *.psm1, *.bat, *.cmd, *.vbs -ErrorAction SilentlyContinue |
        Select-String -Pattern $padrao |
        ForEach-Object { "{0}:{1}: {2}" -f $_.Path.Substring($Pasta.Length).TrimStart('\'), $_.LineNumber, $_.Line.Trim() }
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

function Test-ServicoExiste {
    param([string]$Nome = $ServicoAgente)
    return [bool](Get-Service -Name $Nome -ErrorAction SilentlyContinue)
}
function Test-ServicoParado {
    param([string]$Nome = $ServicoAgente)
    $s = Get-Service -Name $Nome -ErrorAction SilentlyContinue
    return ((-not $s) -or ($s.Status -eq "Stopped"))
}

function Invoke-DesinstaladorFornecedor {
    # Copia o zip, confirma o hash, extrai, verifica que não há reinícios e corre o desinstalador do fornecedor.
    # Devolve $true só se o desinstalador correu e terminou bem.
    $zipPartilha = Join-Path $Partilha $Pacote
    if (-not (Test-Path $zipPartilha)) {
        Write-Log "[Remoção] ERRO: pacote não acessível em $zipPartilha (sem rede ou sem permissão). Nova tentativa na próxima execução."
        return $false
    }
    if ($HashPacote -like "COLE_AQUI*") {
        Write-Log "[Remoção] ERRO: o script ainda não foi configurado (HashPacote)."
        return $false
    }

    if (Test-Path $Staging) { Remove-Item -Recurse -Force $Staging }
    Protect-Folder $Staging
    $zipLocal = Join-Path $Staging $Pacote
    $destino  = Join-Path $Staging "pacote"

    try {
        Copy-Item -Path $zipPartilha -Destination $zipLocal -Force
        Write-Log "[Remoção] Pacote copiado para a pasta local."

        $hashReal = (Get-FileHash -Path $zipLocal -Algorithm SHA256).Hash
        if ($hashReal -ne $HashPacote.Trim().ToUpper()) {
            Write-Log "[Remoção] ERRO: o hash do pacote NÃO coincide (obtido $hashReal). Remoção cancelada."
            return $false
        }
        Write-Log "[Remoção] Hash do pacote confirmado."

        Expand-ZipSeguro -ZipPath $zipLocal -Destino $destino
        $desinst = Get-ChildItem -Path $destino -Recurse -File -Filter $Desinstalador | Select-Object -First 1
        if (-not $desinst) {
            Write-Log "[Remoção] ERRO: o desinstalador $Desinstalador não existe dentro do pacote."
            return $false
        }

        $reinicios = @(Find-ComandosDeReinicio -Pasta $destino)
        foreach ($linha in $reinicios) { Write-Log "[Remoção] REINÍCIO NO PACOTE: $linha" }

        if ($Simular) {
            $estado = if ($reinicios.Count -gt 0) { "ATENÇÃO: $($reinicios.Count) comando(s) de reinício no pacote (ver acima); a remoção real seria bloqueada" } else { "sem comandos de reinício no pacote" }
            Write-Log "[Remoção] SIMULAÇÃO OK: pacote copiado, hash confirmado, desinstalador encontrado em $($desinst.FullName); $estado. Não foi alterado nada."
            return $false
        }
        if ($reinicios.Count -gt 0 -and -not $IgnorarVerificacaoReinicio) {
            Write-Log "[Remoção] ERRO: o pacote tem comandos que podem reiniciar a máquina. Remoção cancelada (este script nunca reinicia). Rever os ficheiros indicados acima."
            return $false
        }

        Write-Log "[Remoção] A correr o desinstalador do fornecedor."
        $ps = Join-Path $env:SystemRoot "System32\WindowsPowerShell\v1.0\powershell.exe"
        $proc = Start-Process -FilePath $ps -WorkingDirectory $desinst.DirectoryName -Wait -PassThru -WindowStyle Hidden `
            -ArgumentList @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", ('"' + $desinst.FullName + '"'))
        $codigo = $proc.ExitCode
        if ($codigo -eq 3010) {
            Write-Log "[Remoção] Desinstalador terminou com 3010: REINÍCIO PENDENTE. O script não reinicia; reiniciar quando for conveniente."
        } elseif ($codigo -eq 1641) {
            Write-Log "[Remoção] AVISO: o desinstalador terminou com 1641 (iniciou um reinício por conta própria). Isto não vem deste script; falar com o fornecedor."
        } elseif ($codigo -ne 0) {
            Write-Log "[Remoção] ERRO: o desinstalador terminou com o código $codigo."
            return $false
        } else {
            Write-Log "[Remoção] Desinstalador do fornecedor terminou sem erros."
        }
        return $true
    } finally {
        if (Test-Path $Staging) { Remove-Item -Recurse -Force $Staging -ErrorAction SilentlyContinue }
    }
}

function Remove-ServicoWindows {
    # Espera que o serviço desapareça; se continuar, para-o, termina o processo e apaga o registo do serviço.
    param([string]$Nome)
    if (-not (Test-ServicoExiste $Nome)) { return }
    if (-not (Wait-Ate -Condicao { -not (Test-ServicoExiste $Nome) } -Segundos $EsperaMaxSeg)) {
        $pidServico = 0
        $wmi = Get-CimInstance -ClassName Win32_Service -Filter "Name='$Nome'" -ErrorAction SilentlyContinue
        if ($wmi) { $pidServico = [int]$wmi.ProcessId }
        if (-not (Test-ServicoParado $Nome)) {
            Write-Log "[Remoção] O serviço «$Nome» continua a correr: a parar."
            try { Stop-Service -Name $Nome -Force -ErrorAction Stop } catch { Write-Log "[Remoção] Stop-Service: $($_.Exception.Message)" }
            if (-not (Wait-Ate -Condicao { Test-ServicoParado $Nome } -Segundos $EsperaMaxSeg) -and $pidServico -gt 0) {
                Write-Log "[Remoção] O serviço «$Nome» não parou: a terminar o processo $pidServico."
                Stop-Process -Id $pidServico -Force -ErrorAction SilentlyContinue
                Wait-Ate -Condicao { Test-ServicoParado $Nome } -Segundos 10 | Out-Null
            }
        }
        if (Test-ServicoExiste $Nome) {
            & sc.exe delete $Nome | Out-Null
            Wait-Ate -Condicao { -not (Test-ServicoExiste $Nome) } -Segundos $EsperaMaxSeg | Out-Null
        }
    }
    if (Test-ServicoExiste $Nome) {
        Write-Log "[Remoção] AVISO: o serviço «$Nome» ficou «marcado para apagar» (algo ainda o tem aberto). Completa-se sozinho quando fechar; não é preciso reiniciar."
    }
}

function Rename-PastaRemovida {
    # Não apaga: renomeia para «<nome>_removido_AAAAMMDD-HHMMSS», para guardar os registos.
    param([string]$Pasta)
    if (-not (Test-Path $Pasta)) { return }
    $novoNome = (Split-Path $Pasta -Leaf) + "_removido_" + (Get-Date).ToString("yyyyMMdd-HHmmss")
    $feito = $false
    for ($i = 1; $i -le 5 -and -not $feito; $i++) {
        try {
            Rename-Item -Path $Pasta -NewName $novoNome -ErrorAction Stop
            Write-Log "[Remoção] Pasta renomeada para $novoNome."
            $feito = $true
        } catch {
            Write-Log "[Remoção] Tentativa $i de renomear a pasta falhou: $($_.Exception.Message)"
            Start-Sleep -Seconds 5
        }
    }
}

function Disable-TarefaInstalacao {
    # A GPO de instalação não apaga a tarefa que já criou: sem isto ela reinstalaria o agente no gatilho seguinte.
    param([switch]$SoSimular)
    $tarefa = Get-ScheduledTask -TaskName $TarefaInstalacao -ErrorAction SilentlyContinue
    if (-not $tarefa -or $tarefa.State -eq "Disabled") { return }
    if ($SoSimular) {
        Write-Log "[Remoção] SIMULAÇÃO: desativaria a tarefa «$TarefaInstalacao»."
        return
    }
    try {
        Disable-ScheduledTask -TaskName $TarefaInstalacao -ErrorAction Stop | Out-Null
        Write-Log "[Remoção] Tarefa «$TarefaInstalacao» desativada, para não reinstalar o agente."
    } catch {
        Write-Log "[Remoção] AVISO: não foi possível desativar a tarefa «$TarefaInstalacao»: $($_.Exception.Message)"
    }
}

function Complete-Remocao {
    # Rede de segurança depois do desinstalador do fornecedor.
    Remove-ServicoWindows $ServicoAgente
    Rename-PastaRemovida $PastaAgente
}

function Remove-AgenteIIS {
    # O agente do IIS não tem desinstalador do fornecedor: serviço e pasta do programa. A pasta de dados fica.
    Write-Log "[Remoção] A remover o agente do IIS (serviço «$ServicoIIS»)."
    Remove-ServicoWindows $ServicoIIS
    Rename-PastaRemovida $PastaIIS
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
    Disable-TarefaInstalacao -SoSimular:$Simular

    $temServico = Test-ServicoExiste
    $temPasta   = Test-Path $PastaAgente
    $temIIS     = (Test-ServicoExiste $ServicoIIS) -or (Test-Path $PastaIIS)
    if (-not $temServico -and -not $temPasta -and -not $temIIS) {
        Write-Log "[Remoção] Agente não encontrado (sem serviço e sem pasta). Nada a remover."
    }
    if ($temServico -or $temPasta) {
        Write-Log "[Remoção] A remover o agente (serviço: $temServico, pasta: $temPasta)."
        $correu = Invoke-DesinstaladorFornecedor
        if ($correu) {
            Complete-Remocao
        } elseif (-not $Simular) {
            # Sem desinstalador (rede, hash, reinício no pacote): não mexer em nada, tentar outra vez mais tarde.
            exit 1
        }
    }
    if ($temIIS) {
        if ($Simular) { Write-Log "[Remoção] SIMULAÇÃO: removeria o agente do IIS («$ServicoIIS» e a pasta $PastaIIS)." }
        else { Remove-AgenteIIS }
    }

    # A marca do pacote do IIS sai sempre que o agente já não existe, para um futuro reinstalar voltar a instalar o pacote do IIS.
    if ((Test-Path $MarcaIIS) -and -not $Simular -and -not (Test-ServicoExiste) -and -not (Test-Path $PastaAgente) -and -not (Test-ServicoExiste $ServicoIIS) -and -not (Test-Path $PastaIIS)) {
        Remove-Item -Path $MarcaIIS -Force
        Write-Log "[Remoção] Marca do pacote do IIS apagada."
    }

    if ($Simular) {
        Write-Log "[Remoção] SIMULAÇÃO terminada. Não foi alterado nada."
    } elseif ($temServico -or $temPasta -or $temIIS) {
        $servicoOk = -not (Test-ServicoExiste) -and -not (Test-ServicoExiste $ServicoIIS)
        $pastaOk   = -not (Test-Path $PastaAgente) -and -not (Test-Path $PastaIIS)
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
