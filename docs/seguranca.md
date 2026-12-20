# Segurança do InfraHub

## 1. Registo de logins e IP real do cliente

**O que fica na Auditoria** (módulo «Administração»): `login_success`, `login_failed` (o nome tentado fica no «alvo»,
sem palavras-passe), `logout` e `api_auth_failed` (token da API inválido, expirado ou sem permissão; o token nunca é
registado). Em cada evento fica o IP. Podem ser exportados em CSV/JSON para o SIEM (Auditoria → Exportar).

**IP real.** O IIS recebe o pedido e passa-o ao waitress em 127.0.0.1; sem configuração, todos os eventos teriam o IP
`127.0.0.1`. O `web.config.example` arranca o waitress com
`--trusted-proxy=127.0.0.1 --trusted-proxy-headers=x-forwarded-for`: o waitress só aceita o IP do cabeçalho quando o
pedido vem do IIS local, usa o último valor da lista (o que o IIS acrescentou) e descarta os restantes `X-Forwarded-*`.
A aplicação lê apenas o `REMOTE_ADDR` (`portal/clientip.py`), nunca o cabeçalho.

### Verificar na VM (1 minuto) — obrigatório
O que o IIS (HttpPlatformHandler) envia depende da versão e da configuração, por isso confirme sempre:

1. Atualize o `web.config` com os dois argumentos novos (compare com `web.config.example`) e reinicie o pool.
2. Faça um login errado a partir do seu PC e veja em **Auditoria → `login_failed`** se o IP é o do seu PC.
3. **Teste de falsificação.** No PowerShell, a partir de um PC (não do servidor):
   `curl.exe -k -X POST https://infrahubbca.bca.cv/login/ -H "X-Forwarded-For: 9.9.9.9" -d "username=teste&password=x"`
   O evento novo tem de mostrar o IP **do PC que fez o curl**, e nunca `9.9.9.9`.

| Resultado | Significa | O que fazer |
|---|---|---|
| IP do seu PC e não `9.9.9.9` | Tudo certo | Nada |
| `127.0.0.1` | O IIS não envia o cabeçalho | Seguro, mas sem IP. Acrescente o cabeçalho no IIS (URL Rewrite: variável `HTTP_X_FORWARDED_FOR` = `{REMOTE_ADDR}`) e repita |
| `9.9.9.9` | O IIS deixa passar o cabeçalho do cliente sem acrescentar o seu | **Não use** esta configuração: o IP pode ser falsificado. Retire os 2 argumentos novos do waitress e fale comigo |

## 2. Bloqueio por tentativas de login falhadas

- **Por conta:** 3 palavras-passe erradas seguidas bloqueiam a conta. Fica bloqueada até um **administrador** a desbloquear
  (Administração → Utilizadores → abrir o utilizador → «Desbloquear conta»). Repor a palavra-passe também desbloqueia.
  Um login certo repõe a contagem a zero. Mesmo com a palavra-passe certa, a conta bloqueada não entra.
- **Por IP:** 20 falhas do mesmo IP em 15 minutos bloqueiam esse IP durante 15 minutos (inclui nomes que não existem).
- **Mensagem igual** para palavra-passe errada, nome inexistente e conta bloqueada, para não revelar que contas existem.
- **Sessões já abertas** não são terminadas pelo bloqueio.
- **Auditoria:** `account_locked`, `account_unlocked`, `login_ip_blocked` (uma vez, quando o IP passa o limite) e
  `login_failed` (com «conta bloqueada» no detalhe quando for o caso).
- A API (tokens) não é afetada por este bloqueio.

**Risco conhecido:** quem souber o nome de um utilizador pode bloqueá-lo de propósito com 3 tentativas. O limite por IP
reduz isto (a partir de um IP só se bloqueiam algumas contas por 15 minutos), mas não o elimina.

**Emergência (o único administrador ficou bloqueado)** — no servidor, com o ambiente virtual:
`python manage.py unlock_user NOME`

## 3. Palavras-passe e sessão

- **Palavras-passe:** mínimo de **12 caracteres**; recusa as mais comuns, as só com números e as parecidas com o nome
  de utilizador ou o e-mail. As palavras-passe temporárias geradas pelo administrador têm 16 caracteres, são mostradas
  uma só vez e têm de ser trocadas no primeiro acesso. A regra aplica-se ao alterar a palavra-passe; as que já existem
  só são verificadas quando forem trocadas.
- **Sessão:** termina após **30 minutos sem atividade** e, mesmo com atividade, ao fim de **12 horas** desde o login
  (`session_expired` na Auditoria). Depois disso a pessoa volta ao login com o aviso «A sessão expirou». Pode mudar os
  valores no `.env`: `INFRAHUB_SESSION_IDLE_MINUTES` e `INFRAHUB_SESSION_MAX_HOURS`.
- **Cookie de sessão:** `HttpOnly`, `SameSite=Lax` e, atrás de HTTPS, `Secure`.
- Ao **alterar a palavra-passe**, as outras sessões dessa conta terminam (a atual mantém-se). Quando o administrador
  **repõe a palavra-passe**, todas as sessões dessa conta terminam.
- A API (tokens) não usa sessões; tem as suas próprias datas de expiração.
- **Forçar a troca a todos:** em Administração → Utilizadores, o botão «Forçar troca de palavras-passe» obriga todos os
  outros utilizadores (incluindo desativados) a trocar a palavra-passe no próximo acesso. Quem já tem sessão aberta é
  levado à página de troca no pedido seguinte. A conta de quem carrega no botão fica de fora (`password_change_forced`
  na Auditoria); o administrador troca a sua em «A minha conta».
