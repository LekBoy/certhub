<#
.SYNOPSIS
  Instala ou atualiza o agente de monitorização do SOC (Windows Monitoring Agent) a partir de uma partilha de rede.
  Pensado para correr por GPO, como SISTEMA, em cada computador do grupo escolhido.

.DESCRIPTION
  1. Só corre com privilégios de administrador (por GPO corre como SISTEMA).
  2. Se o agente já está na versão pretendida, não instala; só trata do IIS (se ativado).
  3. Copia o pacote .zip da partilha para uma pasta local só de administradores.
  4. CONFIRMA O HASH SHA-256 do pacote. Se não coincidir, não instala nada.
  5. Extrai o pacote (com proteção contra caminhos maliciosos no zip) e corre o instalador do fornecedor.
  6. SÓ EM SERVIDORES COM IIS: depois do agente base, instala também o pacote do IIS (WindowsMonitoringExtendAgent),
     pelo mesmo processo. A marca de «já instalado» é o hash do zip (C:\ProgramData\WMA\iis_instalado.txt).
  7. Regista tudo em C:\ProgramData\WMA\instalacao.log.

  Para atualizar o agente: substituir o .zip na partilha e alterar $VersaoAlvo e $HashPacote neste script
  (no pacote do IIS, só o $HashPacoteIIS).
  Assim, uma troca do ficheiro na partilha, sem alteração deste script na GPO, nunca é instalada.

  NAO TESTADO num Windows real: experimentar primeiro num servidor de teste (ver docs/agente-gpo.md).
  Não pôr palavras-passe nem chaves neste ficheiro: a pasta da GPO (SYSVOL) é legível por todos os utilizadores do domínio.
#>

param(
    # Teste: faz tudo (copia, confirma o hash, extrai, procura o instalador) mas NÃO corre os instaladores nem grava marcas.
    [switch]$Simular,
    # Teste: usar outra pasta em vez de $Partilha (por exemplo uma pasta local com os zips).
    [string]$PartilhaAlternativa
)

# ===================== AJUSTAR =====================
$Partilha      = "\\SERVIDORFICHEIROS\Agente$"        # partilha só de leitura para Domain Computers
$Pacote        = "WMA_Installation_Bundle.zip"         # nome do .zip dentro da partilha
$HashPacote    = "COLE_AQUI_O_SHA256_DO_PACOTE"        # Get-FileHash .\WMA_Installation_Bundle.zip -Algorithm SHA256
$VersaoAlvo    = "0.0.0"                               # versão do agente dentro do pacote (ficheiro WindowsMonitoringAgent_Version.txt)
$Instalador    = "WindowsMonitoringAgentInstallation.ps1"   # nome do instalador dentro do pacote

# Pacote do IIS (WindowsMonitoringExtendAgent): só é instalado em servidores com IIS
$InstalarPacoteIIS = $true
$PacoteIIS         = "WindowsMonitoringExtendAgent.zip"
$HashPacoteIIS     = "COLE_AQUI_O_SHA256_DO_PACOTE_IIS"
$InstaladorIIS     = "WindowsMonitoringExtendedAgentInstallation.ps1"

# Regra de rastreio de pedidos falhados no IIS (opção extra, ainda por validar): deixar $false se o pacote do IIS já tratar disto
$ConfigurarIIS = $false
# ====================================================

$ErrorActionPreference = "Stop"
if ($PartilhaAlternativa) { $Partilha = $PartilhaAlternativa }

$Base     = Join-Path $env:ProgramData "WMA"
$Staging  = Join-Path $Base "staging"
$LogFile  = Join-Path $Base "instalacao.log"
$MarcaIIS = Join-Path $Base "iis_instalado.txt"
$FicheiroVersaoLocal = Join-Path $env:ProgramFiles "WindowsMonitoringAgent\WindowsMonitoringAgent_Version.txt"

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

function Get-VersaoLocal {
    # Devolve a versão instalada, ou $null se o agente não está instalado (ou o ficheiro é ilegível).
    if (-not (Test-Path $FicheiroVersaoLocal)) { return $null }
    try { return [version](Get-Content -Path $FicheiroVersaoLocal -TotalCount 1).Trim() } catch { return $null }
}

function Install-Pacote {
    # Copia o zip da partilha, confirma o hash, extrai e corre o instalador. Devolve $true só se tudo correu bem.
    param([string]$Nome, [string]$Zip, [string]$Hash, [string]$NomeInstalador)

    $zipPartilha = Join-Path $Partilha $Zip
    if (-not (Test-Path $zipPartilha)) {
        Write-Log "[$Nome] Pacote não acessível em $zipPartilha (sem rede ou sem permissão). Nova tentativa no próximo arranque."
        return $false
    }

    # Pasta de trabalho limpa e protegida
    if (Test-Path $Staging) { Remove-Item -Recurse -Force $Staging }
    Protect-Folder $Staging
    $zipLocal = Join-Path $Staging $Zip
    $destino  = Join-Path $Staging "pacote"

    try {
        Copy-Item -Path $zipPartilha -Destination $zipLocal -Force
        Write-Log "[$Nome] Pacote copiado para a pasta local."

        $hashReal = (Get-FileHash -Path $zipLocal -Algorithm SHA256).Hash
        if ($hashReal -ne $Hash.Trim().ToUpper()) {
            Write-Log "[$Nome] ERRO: o hash do pacote NÃO coincide (obtido $hashReal). Instalação cancelada."
            return $false
        }
        Write-Log "[$Nome] Hash do pacote confirmado."

        Expand-ZipSeguro -ZipPath $zipLocal -Destino $destino
        $inst = Get-ChildItem -Path $destino -Recurse -File -Filter $NomeInstalador | Select-Object -First 1
        if (-not $inst) {
            Write-Log "[$Nome] ERRO: o instalador $NomeInstalador não existe dentro do pacote."
            return $false
        }

        if ($Simular) {
            Write-Log "[$Nome] SIMULAÇÃO OK: pacote copiado, hash confirmado, instalador encontrado em $($inst.FullName). Não foi instalado nada."
            return $false
        }
        Write-Log "[$Nome] A correr o instalador do fornecedor."
        $ps = Join-Path $env:SystemRoot "System32\WindowsPowerShell\v1.0\powershell.exe"
        $proc = Start-Process -FilePath $ps -WorkingDirectory $inst.DirectoryName -Wait -PassThru -WindowStyle Hidden `
            -ArgumentList @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", ('"' + $inst.FullName + '"'))
        if ($proc.ExitCode -ne 0) {
            Write-Log "[$Nome] ERRO: o instalador terminou com o código $($proc.ExitCode)."
            return $false
        }
        Write-Log "[$Nome] Instalador terminou sem erros."
        return $true
    } finally {
        if (Test-Path $Staging) { Remove-Item -Recurse -Force $Staging -ErrorAction SilentlyContinue }
    }
}

function Install-AgenteBase {
    $local = Get-VersaoLocal
    if ($local -and $local -ge [version]$VersaoAlvo) {
        Write-Log "[Agente] Já na versão $local (alvo $VersaoAlvo). Nada a instalar."
        return
    }
    if ($local) { Write-Log "[Agente] Versão local $local inferior a ${VersaoAlvo}: atualização." } else { Write-Log "[Agente] Não instalado: instalação." }
    if (Install-Pacote -Nome "Agente" -Zip $Pacote -Hash $HashPacote -NomeInstalador $Instalador) {
        $v = Get-VersaoLocal
        if ($v -and $v -ge [version]$VersaoAlvo) {
            Write-Log "[Agente] Instalado. Versão $v."
        } else {
            Write-Log "[Agente] AVISO: o instalador terminou sem erro, mas a versão local é '$v' (esperada $VersaoAlvo). Confirmar manualmente."
        }
    }
}

function Test-TemIIS {
    # Serviço do IIS (World Wide Web Publishing). Funciona em qualquer Windows, sem módulos extra.
    return [bool](Get-Service -Name W3SVC -ErrorAction SilentlyContinue)
}

function Install-PacoteIIS {
    if (-not (Test-TemIIS)) { return }   # sem IIS: este pacote não se aplica
    if (-not (Get-VersaoLocal)) {
        Write-Log "[IIS] O agente base ainda não está instalado: o pacote do IIS fica para a próxima execução."
        return
    }
    if ($HashPacoteIIS -like "COLE_AQUI*") {
        Write-Log "[IIS] ERRO: HashPacoteIIS por configurar."
        return
    }
    $esperado = $HashPacoteIIS.Trim().ToUpper()
    if ((Test-Path $MarcaIIS) -and ((Get-Content -Path $MarcaIIS -TotalCount 1).Trim().ToUpper() -eq $esperado)) {
        Write-Log "[IIS] Pacote do IIS já instalado (mesmo hash). Nada a fazer."
        return
    }
    if (Install-Pacote -Nome "IIS" -Zip $PacoteIIS -Hash $HashPacoteIIS -NomeInstalador $InstaladorIIS) {
        Set-Content -Path $MarcaIIS -Value $esperado
        Write-Log "[IIS] Pacote do IIS instalado."
    }
}

function Set-IISRastreio {
    # Só em servidores com IIS: Failed Request Tracing como pede o documento do fornecedor (todos os conteúdos, 401-999, Warning).
    if (-not (Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue)) { return }
    if (-not (Get-WindowsFeature Web-Server).Installed) { return }
    Install-WindowsFeature Web-Http-Logging, Web-Http-Tracing | Out-Null
    Import-Module WebAdministration
    foreach ($site in (Get-Website).Name) {
        $log = "/system.applicationHost/sites/site[@name='$site']/traceFailedRequestsLogging"
        Set-WebConfigurationProperty $log -Name enabled -Value $true
        Set-WebConfigurationProperty $log -Name directory -Value "C:\inetpub\logs\FailedReqLogFiles"
        Set-WebConfigurationProperty $log -Name maxLogFiles -Value 50
        $ps = "MACHINE/WEBROOT/APPHOST/$site"
        $f  = "system.webServer/tracing/traceFailedRequests"
        if (-not (Get-WebConfiguration -PSPath $ps -Filter "$f/add[@path='*']")) {
            Add-WebConfigurationProperty -PSPath $ps -Filter $f -Name "." -Value @{ path = "*" }
            $r = "$f/add[@path='*']"
            foreach ($p in "ASP", "ASPNET", "ISAPI Extension", "WWW Server") {
                Add-WebConfigurationProperty -PSPath $ps -Filter "$r/traceAreas" -Name "." -Value @{ provider = $p; verbosity = "Warning" }
            }
            Set-WebConfigurationProperty -PSPath $ps -Filter "$r/failureDefinitions" -Name statusCodes -Value "401-999"
            Write-Log "IIS: regra de rastreio criada no site $site."
        }
    }
}

# ----------------------------- Principal -----------------------------
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    exit 0   # sem privilégios de administrador (ex.: sessão de utilizador normal): não faz nada
}

$mutex = New-Object System.Threading.Mutex($false, "Global\WMA_Instalacao")
if (-not $mutex.WaitOne(0)) { exit 0 }   # outra instância já está a correr
try {
    Protect-Folder $Base

    if ($HashPacote -like "COLE_AQUI*" -or $VersaoAlvo -eq "0.0.0") {
        Write-Log "ERRO: o script ainda não foi configurado (HashPacote/VersaoAlvo)."
        exit 1
    }

    Install-AgenteBase
    if ($InstalarPacoteIIS) {
        try { Install-PacoteIIS } catch { Write-Log "ERRO no pacote do IIS: $($_.Exception.Message)" }
    }

    if ($ConfigurarIIS) {
        try { Set-IISRastreio } catch { Write-Log "ERRO no IIS: $($_.Exception.Message)" }
    }
} catch {
    Write-Log "ERRO: $($_.Exception.Message)"
    exit 1
} finally {
    $mutex.ReleaseMutex()
    $mutex.Dispose()
}
