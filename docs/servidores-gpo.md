# Relatório diário dos servidores (módulo Servidores)

Cada servidor envia ao InfraHub, uma vez por dia, o estado do agente de monitorização e os programas instalados.
O InfraHub só **recebe**: não se liga aos servidores nem executa nada neles.

## 1. No InfraHub (uma vez)
1. Exportar os servidores do grupo da GPO (na VM ou num PC com as ferramentas do AD):
   ```powershell
   Get-ADGroupMember "GRP-Agente-SOC-DIS" | Get-ADComputer -Properties OperatingSystem, IPv4Address |
     Select-Object Name, OperatingSystem, IPv4Address | Export-Csv servidores.csv -NoTypeInformation -Encoding UTF8
   ```
2. No InfraHub: módulo Servidores → «Importar lista» → escolher o CSV (repetir quando o grupo mudar; é seguro). Também existe `python manage.py servidores_import`.
3. `python manage.py servidores_token`: mostra o token **uma só vez**. Gerar outro desativa o anterior (é assim que se roda).

Só são aceites relatórios de servidores **desta lista**, vindos do **IP** que ela indica (se o IP estiver preenchido).
Tudo o que é recusado fica na Auditoria (módulo Servidores).

## 2. O script (`scripts/windows/Enviar-Relatorio-Servidor.ps1`)
1. Editar o bloco de configuração: `$Url` (`https://<endereço do InfraHub>/api/servers/report/`) e `$Token`.
   O ficheiro vai para a GPO e é legível por computadores do domínio: por isso o token só envia relatórios.
2. Testar à mão num servidor, como administrador, sem enviar: `.\Enviar-Relatorio-Servidor.ps1 -Simular`
   (mostra o JSON; tem de listar programas). Depois o envio real: `.\Enviar-Relatorio-Servidor.ps1 -SemEspera`.
   Registo em `C:\ProgramData\InfraHubReport\relatorio.log`.
3. Assinar no InfraHub, como o script do agente.

## 3. A GPO (a seguir ao teste manual)
Tarefa agendada diária, como SISTEMA, com o script assinado, numa GPO própria ligada ao mesmo grupo.
O script faz uma pausa aleatória (até 15 min) para os servidores não enviarem todos ao mesmo tempo.

## Limites
- Só vê instalações normais (não vê programas portáteis nem bibliotecas dentro de aplicações).
- Programas por utilizador só aparecem se o utilizador tiver sessão aberta à hora do envio.
- A 1.ª recolha de cada servidor é a base: só as mudanças seguintes ficam no histórico.
