# Instalar o agente de monitorização (SOC) por GPO

Guia para instalar o agente em vários computadores Windows com o Active Directory da empresa, sem ir um a um.
O script é `scripts/windows/Instalar-Agente-WMA.ps1`.

> **Estado:** o script tem a sintaxe validada e a extração do zip testada, mas **nunca correu num Windows real**.
> Faça sempre um piloto com 1 ou 2 máquinas antes de alargar.

## Como funciona

1. O pacote do fornecedor (`WMA_Installation_Bundle.zip`) fica numa **partilha só de leitura**.
2. Uma GPO manda cada computador do grupo correr o script, como **SISTEMA**.
3. O script vê a versão do agente instalada. Se falta ou é antiga, copia o pacote para `C:\ProgramData\WMA\staging`
   (pasta só de administradores), **confirma o hash SHA-256**, extrai e corre o instalador do fornecedor.
4. Regista tudo em `C:\ProgramData\WMA\instalacao.log`.

Se a partilha não estiver acessível (computador fora da rede da empresa), o script regista e sai sem erro;
tenta outra vez no arranque seguinte.

## 1. A partilha

Num servidor de ficheiros (nunca num controlador de domínio nem na pasta de um utilizador):

- Pasta `D:\Agente`, partilhada como `Agente$`.
- Permissões de partilha **e** NTFS: **só leitura** para `Domain Computers`; **escrita só** para o grupo de administração.
- Dentro: apenas `WMA_Installation_Bundle.zip`.

Quem puder escrever aqui pode pôr código a correr como SISTEMA em todos os computadores. O hash fixado no script é a segunda proteção.

## 2. Preparar o script

Abra `Instalar-Agente-WMA.ps1` e preencha a secção **AJUSTAR**:

| Variável | O que pôr |
|---|---|
| `$Partilha` | `\\SERVIDORFICHEIROS\Agente$` |
| `$Pacote` | nome do `.zip` |
| `$HashPacote` | `Get-FileHash .\WMA_Installation_Bundle.zip -Algorithm SHA256` (da cópia que reviu) |
| `$VersaoAlvo` | versão do agente, conteúdo de `WindowsMonitoringAgent_Version.txt` dentro do pacote |
| `$Instalador` | `WindowsMonitoringAgentInstallation.ps1` |
| `$ConfigurarIIS` | `$false` até validar a parte do IIS (ver abaixo) |

Leia primeiro o instalador do fornecedor e confirme o que ele altera.
**Não ponha palavras-passe nem chaves no script**: a pasta da GPO é legível por todos os utilizadores do domínio.

Para **atualizar** o agente mais tarde: troque o `.zip` na partilha e altere `$VersaoAlvo` e `$HashPacote` no script da GPO.

## 3. Criar o grupo e a GPO

1. **Grupo de computadores:** em *Active Directory Users and Computers*, crie o grupo de segurança `GRP-Agente-SOC`
   e acrescente as **contas dos computadores** (comece com 1 ou 2 de teste).
2. **GPO:** *Group Policy Management* → botão direito na OU (ou no domínio) → *Create a GPO in this domain, and Link it here…*
   → nome `SOC - Agente de Monitorização`.
3. **Scope → Security Filtering:** retire `Authenticated Users` e acrescente `GRP-Agente-SOC`.
4. **Scope → WMI Filtering** (opcional, ver abaixo).
5. **Delegation:** só o grupo de administração do AD pode editar a GPO (editar a GPO é executar código em todas as máquinas).

### Regra que executa o script (opção recomendada: script de arranque)

*Computer Configuration → Policies → Windows Settings → Scripts (Startup/Shutdown)* → duplo clique em **Startup**
→ separador **PowerShell Scripts** → **Show Files…** → copie `Instalar-Agente-WMA.ps1` para a pasta que abre → **Add…** → escolha o ficheiro → OK.

- Corre **ao arrancar** o computador, antes de alguém iniciar sessão, como SISTEMA.
- Se o computador não tiver acesso à partilha nesse momento, tenta outra vez no arranque seguinte.

### Alternativa: tarefa imediata (sem reiniciar)

*Computer Configuration → Preferences → Control Panel Settings → Scheduled Tasks → New → Immediate Task (At least Windows 7)*:

- Ação: *Run as* `NT AUTHORITY\System`, *Run whether user is logged on or not*, *Run with highest privileges*.
- Programa: `powershell.exe`; argumentos: `-NoProfile -ExecutionPolicy Bypass -File "\\DOMINIO\NETLOGON\Instalar-Agente-WMA.ps1"`
  (o script tem de estar na pasta NETLOGON do domínio, que só os administradores do domínio podem alterar).
- Corre no próximo refresco da política (cerca de 90 minutos), sem reiniciar. Para forçar: `gpupdate /force` no computador.

## 4. Servidores, PCs e portáteis

A GPO de **Computer Configuration** aplica-se a **contas de computador**; é igual para servidores, PCs e portáteis.
O que decide quem recebe é o grupo `GRP-Agente-SOC` e, se quiser, um filtro WMI.

| Quem | Filtro WMI (`root\CIMv2`) |
|---|---|
| Só servidores | `SELECT * FROM Win32_OperatingSystem WHERE ProductType = "3"` |
| Só PCs e portáteis | `SELECT * FROM Win32_OperatingSystem WHERE ProductType = "1"` |
| Controladores de domínio | `ProductType = "2"` (normalmente deixam-se de fora) |

Antes de pôr o agente em PCs e portáteis, **confirme com o fornecedor que o agente o suporta**:
o documento SOC.DOC.001 fala em Windows Server 2008 R2 a 2022 de 64 bits.

Portáteis: só instalam quando arrancam **ligados à rede da empresa (ou VPN de arranque)**, porque precisam de chegar à partilha.
Quem estiver sempre em teletrabalho sem VPN no arranque não recebe o agente por este método.

## 5. Piloto

No computador de teste (já no grupo):

```powershell
gpupdate /force          # só para a tarefa imediata
gpresult /scope computer /r    # a GPO deve aparecer em "Applied Group Policy Objects"
Get-Content C:\ProgramData\WMA\instalacao.log
```

Deve aparecer «Hash do pacote confirmado» e «Agente instalado. Versão …». Peça ao SOC que confirme que **chegam dados**.
Só depois acrescente mais máquinas ao grupo, por vagas.

Num computador onde o agente já foi instalado à mão, o script não reinstala se a versão local já for igual ou superior à `$VersaoAlvo`.

## 6. Computadores sem Internet

A instalação não descarrega nada (o instalador do fornecedor não tem endereços). A Internet só é precisa para o agente **enviar** os logs ao SOC.
Veja o destino no ficheiro de configuração do agente e teste com `Test-NetConnection NOME -Port PORTA`.
Se falhar, abra uma regra de saída **só para esses computadores e só para esse destino e porta**.

## 7. Parte do IIS (opcional, `$ConfigurarIIS = $true`)

Liga o *Failed Request Tracing* em cada site (todos os conteúdos, códigos 401-999, *Verbosity* Warning, pasta por defeito).
Só em servidores com IIS. **Ainda por validar**; antes de a ativar, tire duas dúvidas ao fornecedor:

- *Verbosity*: o texto do documento diz Warning, a imagem mostra Verbose.
- O `iis.yml` lê `*.log`, mas o IIS grava estes rastreios em `.xml`.

Experimente num servidor e confirme a regra no IIS Manager (*Failed Request Tracing Rules*).

## 8. Desfazer

Retirar a GPO **não desinstala** o agente. Peça ao fornecedor o procedimento de desinstalação e guarde-o.
