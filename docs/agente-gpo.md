# Instalar o agente de monitorização (SOC) por GPO

Guia para instalar o agente em vários computadores Windows com o Active Directory da empresa, sem ir um a um.
O script é `scripts/windows/Instalar-Agente-WMA.ps1`.

> **Estado:** o script tem a sintaxe validada e a extração do zip testada, mas **nunca correu num Windows real**.
> Faça sempre um piloto com 1 ou 2 máquinas antes de alargar.

## Como funciona

1. Os pacotes do fornecedor ficam numa **partilha só de leitura**: `WMA_Installation_Bundle.zip` (agente base, para todos)
   e `WindowsMonitoringExtendAgent.zip` (componente do IIS, só para servidores com IIS).
2. Uma GPO manda cada computador do grupo correr o script, como **SISTEMA**.
3. O script vê a versão do agente instalada. Se falta ou é antiga, copia o pacote para `C:\ProgramData\WMA\staging`
   (pasta só de administradores), **confirma o hash SHA-256**, extrai e corre o instalador do fornecedor.
4. **Só se o computador tiver IIS** (serviço `W3SVC`) e o agente base já estiver instalado, repete o mesmo processo para o
   pacote do IIS. A marca de «já instalado» é o hash do zip, guardado em `C:\ProgramData\WMA\iis_instalado.txt`.
5. Regista tudo em `C:\ProgramData\WMA\instalacao.log`.

Se a partilha não estiver acessível (computador fora da rede da empresa), o script regista e sai sem erro;
tenta outra vez no arranque seguinte.

## 1. A partilha

Num servidor de ficheiros (nunca num controlador de domínio nem na pasta de um utilizador):

- Pasta `D:\Agente`, partilhada como `Agente$`.
- Permissões de partilha **e** NTFS: **só leitura** para `Domain Computers`; **escrita só** para o grupo de administração.
- Dentro: apenas `WMA_Installation_Bundle.zip` e `WindowsMonitoringExtendAgent.zip`.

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
| `$InstalarPacoteIIS` | `$true` para instalar o pacote do IIS nos servidores com IIS |
| `$PacoteIIS` / `$HashPacoteIIS` / `$InstaladorIIS` | `WindowsMonitoringExtendAgent.zip`, o seu SHA-256, e `WindowsMonitoringExtendedAgentInstallation.ps1` |
| `$ConfigurarIIS` | `$false` (regra extra de rastreio, por validar; ver secção 7) |

Leia primeiro o instalador do fornecedor e confirme o que ele altera.
**Não ponha palavras-passe nem chaves no script**: a pasta da GPO é legível por todos os utilizadores do domínio.

Para **atualizar** o agente mais tarde: troque o `.zip` na partilha e altere `$VersaoAlvo` e `$HashPacote` no script da GPO.
No pacote do IIS basta alterar `$HashPacoteIIS`: o hash novo faz o script voltar a instalar.

## 3. Criar o grupo e a GPO

1. **Grupo de computadores:** em *Active Directory Users and Computers*, crie o grupo de segurança `GRP-Agente-SOC`
   e acrescente as **contas dos computadores** (comece com 1 ou 2 de teste).
2. **GPO:** *Group Policy Management* → botão direito na OU (ou no domínio) → *Create a GPO in this domain, and Link it here…*
   → nome `SOC - Agente de Monitorização`.
3. **Scope → Security Filtering:** retire `Authenticated Users` e acrescente `GRP-Agente-SOC`.
4. **Scope → WMI Filtering** (opcional, ver abaixo).
5. **Delegation:** só o grupo de administração do AD pode editar a GPO (editar a GPO é executar código em todas as máquinas).

### Regra que executa o script: script de arranque (só estações de trabalho)

*Computer Configuration → Policies → Windows Settings → Scripts (Startup/Shutdown)* → duplo clique em **Startup**
→ separador **PowerShell Scripts** → **Show Files…** → copie `Instalar-Agente-WMA.ps1` para a pasta que abre → **Add…** → escolha o ficheiro → OK.

- Corre **ao arrancar** o computador, antes de alguém iniciar sessão, como SISTEMA.
- Se o computador não tiver acesso à partilha nesse momento, tenta outra vez no arranque seguinte.

### Regra que executa o script: tarefa imediata (servidores; também serve para estações)

*Computer Configuration → Preferences → Control Panel Settings → Scheduled Tasks → New → Immediate Task (At least Windows 7)*:

- Ação: *Run as* `NT AUTHORITY\System`, *Run whether user is logged on or not*, *Run with highest privileges*.
- Programa: `powershell.exe`; argumentos: `-NoProfile -ExecutionPolicy Bypass -File "\\DOMINIO\NETLOGON\Instalar-Agente-WMA.ps1"`
  (o script tem de estar na pasta NETLOGON do domínio, que só os administradores do domínio podem alterar).
- Corre no próximo refresco da política (cerca de 90 minutos), sem reiniciar. Para forçar: `gpupdate /force` no computador.

### O script nunca reinicia o computador

Em servidores um reinício não pode acontecer por causa desta GPO. Por isso:

- **Servidores: usar a tarefa imediata** (acima), nunca o script de arranque.
- O script **não tem comandos de reinício**. Antes de correr o instalador do fornecedor, procura nos ficheiros do pacote (`.ps1`, `.bat`, `.cmd`, `.vbs`)
  comandos como `Restart-Computer`, `Stop-Computer`, `shutdown`, `Win32Shutdown` ou `-Restart`. Se encontrar, **não instala** e escreve no log o ficheiro e a linha.
  Para ver isto sem instalar nada: `.\Instalar-Agente-WMA.ps1 -Simular -PartilhaAlternativa <pasta>` e ler `C:\ProgramData\WMA\instalacao.log`.
- O código de saída **3010** («reinício pendente») conta como sucesso: o agente fica instalado e o log regista que há um reinício pendente. Quando reiniciar fica ao critério de quem administra.
- Linhas `AVISO msiexec sem /norestart` no log não bloqueiam, mas convém confirmar com o fornecedor que o instalador não reinicia por si.
- Se o aviso de reinício for só uma palavra num comentário do instalador, e depois de rever o ficheiro à mão, pode pôr `$IgnorarVerificacaoReinicio = $true` no topo do script.
- **Limite honesto:** o script só consegue ver comandos que estejam escritos nos ficheiros do pacote. Se o próprio instalador (por exemplo, um `.exe` ou `.msi`) pedir um reinício, só o teste num servidor de ensaio o revela.

**Entrar no grupo sem reiniciar o servidor.** A conta do computador só vê o grupo novo quando renova os seus bilhetes Kerberos. Sem reiniciar:

```powershell
klist -lh 0 -li 0x3e7 purge
gpupdate /force
```

Esperar antes que a alteração do grupo se replique no controlador de domínio que o servidor usa. Testar primeiro num servidor menos crítico.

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

**Teste prévio no seu PC, sem instalar nada** (PowerShell como administrador, com o script já preenchido):

```powershell
powershell -ExecutionPolicy Bypass -File .\Instalar-Agente-WMA.ps1 -Simular
```

O `-Simular` copia o pacote, confirma o hash, extrai e encontra o instalador, mas **não o corre**. Para testar com uma pasta local
em vez da partilha, junte `-PartilhaAlternativa C:\TestePartilha`. Veja o resultado em `C:\ProgramData\WMA\instalacao.log`
(procure «SIMULAÇÃO OK»). Com a GPO não se passa nenhum parâmetro, por isso a GPO instala sempre a sério.

**Piloto na GPO**, no computador de teste (já no grupo):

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

## 7. Parte do IIS

- O **pacote do IIS** (`WindowsMonitoringExtendAgent`) instala-se pelo mesmo processo, só onde há IIS, depois do agente base.
  Confirme no piloto que o instalador corre sozinho, sem janelas nem perguntas (por GPO corre sem ninguém a ver).
- O documento do fornecedor também pede o **Failed Request Tracing** em cada site. Se o instalador do IIS não o configurar,
  pode ativar `$ConfigurarIIS = $true` (regra: todos os conteúdos, códigos 401-999, *Verbosity* Warning, pasta por defeito).
  Essa regra **ainda não foi validada**; antes, tire duas dúvidas ao fornecedor:
  - *Verbosity*: o texto do documento diz Warning, a imagem mostra Verbose.
  - O `iis.yml` lê `*.log`, mas o IIS grava estes rastreios em `.xml`.

Experimente num servidor com IIS e confirme a regra no IIS Manager (*Failed Request Tracing Rules*).

## 8. Problemas que já encontrámos

| Sintoma | Causa e solução |
|---|---|
| *Show Files* dá «Windows cannot access ... Startup» | O Explorador abre sem elevação. Abra o `gpmc.msc` **a partir de um PowerShell elevado** e copie o script para a pasta da GPO pela consola (`Copy-Item`). `whoami /groups` com «Group used for deny only» em *Domain Admins* = janela sem elevação |
| O script não corre no arranque; o evento «Startup script concluído» dura **0 segundos** | O `psscripts.ini` da GPO aponta para um caminho local do controlador (`C:\Windows\SYSVOL\...`). No *Edit…* da entrada, use o **caminho de rede completo** `\\bca.ad\SysVol\bca.ad\Policies\{GUID}\Machine\Scripts\Startup\Instalar-Agente-WMA.ps1`. Verifique com `Get-Content \\bca.ad\SysVol\bca.ad\Policies\{GUID}\Machine\Scripts\psscripts.ini` |
| `gpresult` diz «Not Applied (Unknown Reason)» | O computador ainda não sabe que está no grupo: `klist -li 0x3e7 purge` e `gpupdate /force`, ou reinicie |
| O script entrou no separador errado | Tem de estar em *Startup → **PowerShell Scripts***, e não em *Scripts* (esse é para `.bat`) |
| `$Partilha = "V:\..."` | Unidades mapeadas não existem para a conta de sistema. Use sempre caminho de rede |
| A janela do PC diz «running scripts is disabled» | Política `Restricted`. Corra com `powershell -ExecutionPolicy Bypass -File ...` |
| `$VersaoAlvo` diferente da versão que o agente escreve | O script reinstala em **todos** os arranques. Tem de ser igual ao conteúdo de `WindowsMonitoringAgent_Version.txt` |

Teste sem reiniciar (como a GPO, mas só o script, não a entrega): tarefa agendada como SISTEMA com `schtasks /create ... /ru SYSTEM`, correr com `/run` e apagar no fim.
Atenção: se o ficheiro for a versão antiga do script (sem `param(`), o `-Simular` é ignorado e instala-se a sério.

## 9. Remover o agente

Retirar a GPO de instalação **não desinstala** o agente. Para remover há o script `Desinstalar-Agente-WMA.ps1`, que corre por outra GPO.

**O que o script faz.** Corre o **desinstalador do próprio fornecedor** (`Uninstall-Monitoring-Service.ps1`, que vem dentro do mesmo pacote do instalador),
de forma que, se o fornecedor o alterar, basta trocar o pacote na partilha e atualizar o `$HashPacote` (nos dois scripts): a lógica da remoção não é nossa.
1. Copia o pacote da partilha, **confirma o hash**, extrai e procura nele comandos de reinício. Se houver, **não corre**.
2. Corre o desinstalador do fornecedor.
3. Rede de segurança, porque o do fornecedor só espera 1 segundo depois de parar o serviço: **espera** que o serviço pare e desapareça (até 30 s), termina o processo se for preciso, e apaga o registo do serviço se o fornecedor não o fez.
4. **Renomeia** a pasta `C:\Program Files\WindowsMonitoringAgent` para `…_removido_AAAAMMDD-HHMMSS` (não apaga: guarda os registos).
   Sem a pasta original, o instalador e o relatório deixam de ver o agente como instalado.
5. **Servidores com IIS:** remove também o serviço `Windows Monitoring Extended Agent` (o nome tem espaços). Este agente **não tem desinstalador do fornecedor** (a pasta só traz o executável e a configuração), por isso o script faz o mesmo que a rede de segurança acima: espera que o serviço pare, termina o processo se for preciso, apaga o serviço e **renomeia** `C:\Program Files\WindowsMonitoringExtendedAgent` para `…_removido_AAAAMMDD-HHMMSS`. A pasta de dados e registos `C:\ProgramData\WindowsMonitoringExtendedAgent` fica como está. Só corre depois de o agente base ter sido removido com sucesso.
6. Apaga a marca do pacote do IIS, para um futuro reinstalar voltar a instalar também a parte do IIS.
7. Confirma no fim que os serviços e as pastas já não existem, e regista tudo em `C:\ProgramData\WMA\instalacao.log`.

**Nunca reinicia o computador.** O serviço só fica «marcado para apagar» se algo o tiver aberto, e isso resolve-se sozinho.
Se o computador já não tem o agente, o script só regista «nada a remover».

**Configurar:** os três primeiros valores (`$Partilha`, `$Pacote`, `$HashPacote`) são **os mesmos do script de instalação**.

**Teste antes de usar** (num computador de teste, como administrador). Com `-Simular` faz tudo até encontrar o desinstalador, sem o correr:
```powershell
powershell -ExecutionPolicy Bypass -File .\Desinstalar-Agente-WMA.ps1 -Simular
Get-Content C:\ProgramData\WMA\instalacao.log -Tail 10
```
Deve ver «SIMULAÇÃO OK» e «sem comandos de reinício no pacote».

### A GPO de remoção
1. Copie o script (assinado) para a pasta NETLOGON, junto ao do instalador.
2. Crie a GPO `SOC - Agente (Remover)`. **Security Filtering:** só o grupo `GPO-SOC-Agent-Uninstall` (tire `Authenticated Users`; em *Delegation* mantenha `Authenticated Users` com **Read**).
3. *Computer Configuration → Preferences → Control Panel Settings → Scheduled Tasks → New → Scheduled Task (At least Windows 7)*:
   - **General:** Action `Replace`, nome `Remover agente SOC`, `NT AUTHORITY\System`, *Run whether user is logged on or not*, *Run with highest privileges*.
   - **Triggers:** **Daily** a uma hora calma (repete se na primeira vez a partilha estava inacessível; depois de removido, só regista «nada a remover»). O gatilho *At task creation/modification* **não correu** quando a tarefa chegou ao computador de teste, por isso não conte com ele: para remover já, corra `Start-ScheduledTask -TaskName "Remover agente SOC"` no computador.
   - **Actions:** `powershell.exe`, argumentos `-NoProfile -ExecutionPolicy Bypass -File "\\SERVIDOR\netlogon\PASTA\Desinstalar-Agente-WMA.ps1"`.
   - **Conditions:** nada marcado. **Settings:** *Allow task to be run on demand*, parar ao fim de 1 hora, *Do not start a new instance*.
   - **Common:** deixe **Apply once and do not reapply DESMARCADO**. Com essa opção, o computador aplica a tarefa uma vez e ignora qualquer correção posterior da GPO (ficou provado no teste: a ação corrigida nunca chegou ao computador). Sem ela, a tarefa é recriada em cada refresco, e o script é seguro de correr várias vezes (se não há nada a remover, só regista).
   - **Ação:** *Program/script* = `powershell.exe` e *Add arguments* = `-NoProfile -ExecutionPolicy Bypass -File "\\…\netlogon\…\Desinstalar-Agente-WMA.ps1"`. Se os argumentos forem escritos no campo do programa, a tarefa falha com o código `0x80070057` e o script nem arranca.
4. Ligue a GPO às mesmas OUs da GPO de instalação.

### Para a remoção ficar (muito importante)
Se o computador continuar no grupo de instalação, a GPO de instalação **volta a instalar o agente**. Duas proteções, use as duas:
- **Na GPO de instalação**, na tarefa `Instalar agente SOC`: *Common → Item-level targeting → New Item → Security Group → `GPO-SOC-Agent-Uninstall` → Computer in group → Item Options → **Is Not***. Assim, quem está no grupo de remoção deixa de **receber** a tarefa de instalação. Mas isto **não apaga** uma tarefa que o computador já tenha (confirmado no teste, mesmo com *Remove this item when it is no longer applied*). Por isso o script de remoção **desativa a tarefa `Instalar agente SOC`** no computador (fica desativada, não apagada). Se mudou o nome da tarefa na GPO de instalação, mude também `$TarefaInstalacao` no script de remoção.

**Cuidado com *Apply once* na tarefa de instalação.** Com essa opção marcada, a GPO não recria nem reativa a tarefa num computador que já a recebeu. Como o script de remoção a **desativa**, um computador removido e depois devolvido ao grupo de instalação fica com a tarefa `Disabled` e o agente não reinstala, sem aviso. Se marcar *Apply once*, lembre-se de reativar à mão nesses casos: `Enable-ScheduledTask -TaskName "Instalar agente SOC"`. Sem *Apply once*, a GPO recria a tarefa ativa em cada refresco, e o «Instalar outra vez» funciona sozinho. Na tarefa de **remoção**, deixe *Apply once* desmarcado (ver acima).
- **Ao remover um computador:** tire-o do grupo `…Install-…` e ponha-o em `GPO-SOC-Agent-Uninstall`.

### Passo a passo, por computador
1. No AD: tirar do grupo de instalação e pôr no grupo de remoção.
2. Esperar alguns minutos pela replicação entre controladores de domínio.
3. No computador, sem reiniciar: `klist -lh 0 -li 0x3e7 purge` e `gpupdate /force`.
4. Ver o log e confirmar: `Get-Service WindowsMonitoringAgent` deve dar erro, e a pasta `…_removido_…` deve existir. Num servidor com IIS, `Get-Service "Windows Monitoring Extended Agent"` também deve dar erro.
5. No InfraHub, o computador passa a «Sem agente» no próximo relatório.

### Instalar outra vez
Tire o computador do grupo de remoção e ponha-o no de instalação. Como a pasta original já não existe, o instalador volta a instalar.
O guia antigo, de correr à mão o `Uninstall-Monitoring-Service.ps1` e reiniciar, já não é preciso.
