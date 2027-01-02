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

## 4. MFA (verificação em dois passos, TOTP)

**Para o utilizador** («A minha conta» → «Verificação em dois passos»): instala uma app de autenticação (Microsoft
Authenticator, Google Authenticator, …), lê o código QR, escreve o código de 6 dígitos e guarda os **8 códigos de
recuperação** (só são mostrados uma vez; cada um serve uma só vez). A partir daí, o login pede a palavra-passe e depois o código.

**Para o administrador** (Administração → **Segurança**):
- «Tornar obrigatório»: quem ainda não tem MFA é levado a configurá-lo no próximo acesso e não vê mais nada até o fazer.
  Antes de ligar, configure o seu próprio MFA e guarde os códigos de recuperação.
- A página lista os utilizadores ativos sem MFA. Em Utilizadores, quem tem MFA mostra a etiqueta «MFA».
- Utilizador que perdeu o telemóvel **e** os códigos: abrir o utilizador → «Remover MFA». Terá de o configurar de novo.
- **Emergência** (o único administrador perdeu tudo), no servidor: `python manage.py reset_mfa NOME`.

**Como funciona (segurança):**
- O segredo fica **cifrado** na base de dados (Fernet, com a 1.ª chave de `INFRAHUB_FILE_KEY` se existir; senão com uma
  chave derivada da `DJANGO_SECRET_KEY`). Os códigos de recuperação só existem como hash.
- Um código TOTP só serve **uma vez** (guarda-se o último passo usado) e aceita ±30 s de diferença de relógio.
- Erros no código contam para o **bloqueio da conta** (3 falhas) e para o limite por IP. Ficam na Auditoria:
  `mfa_enabled`, `mfa_disabled`, `mfa_failed`, `mfa_recovery_used`, `mfa_recovery_regenerated`, `mfa_reset`,
  `mfa_requirement_changed`.
- Após a palavra-passe certa, o pedido de login fica pendente na sessão durante 5 minutos, **sem sessão iniciada**.
- O formulário de login do **Django admin (`/admin/`)** foi desativado: redireciona para o login do InfraHub, para não
  contornar o MFA. O `/admin/` continua só para superadministradores.
- A API (tokens) não usa MFA.
- Se alterar a `DJANGO_SECRET_KEY` (e não houver `INFRAHUB_FILE_KEY`), os segredos MFA deixam de poder ser lidos. Defina
  `INFRAHUB_FILE_KEY` antes de rodar a `DJANGO_SECRET_KEY`.

## 5. Django admin («Admin técnico»)

**Desligado por defeito:** `/admin/` devolve 404, como se não existisse, e o item «Admin técnico» não aparece no menu.
A gestão normal faz-se toda no InfraHub. Para emergências há comandos no servidor, sem precisar do admin:
`python manage.py unlock_user NOME`, `reset_mfa NOME`, `changepassword NOME` e `createsuperuser`.

**Ligar só em emergência** (só quem tem acesso ao servidor o pode fazer; ninguém consegue pela aplicação):
1. No `.env`: `INFRAHUB_ENABLE_DJANGO_ADMIN=1` e reiniciar o pool.
2. Fazer o que for preciso e **voltar a apagar a linha** e reiniciar o pool.

**Enquanto estiver ligado:**
- Só entram **superadministradores com MFA ativo** (sem MFA são levados a configurá-lo). Os outros recebem 403.
- O formulário de login do Django está desativado: o login é sempre o do InfraHub, com MFA.
- Auditoria: `django_admin_access` (o 1.º acesso de cada sessão), `django_admin_change` (cada pedido que altera dados) e
  `django_admin_denied` (utilizador sem permissão que tentou entrar).

## 6. Limites da API, verificação de configuração e dependências

**Limites da API de assinatura (`POST /api/sign/`):**
- **Tokens inválidos:** 20 em 15 minutos do mesmo IP bloqueiam esse IP na API durante 15 minutos (resposta 429, `Retry-After`).
  Enquanto bloqueado, nem um token válido desse IP é aceite. Fica `api_ip_blocked` na Auditoria (uma vez).
- **Pedidos por utilizador:** 60 por minuto (resposta 429). Um pipeline normal está muito abaixo disto; se precisar de mais,
  `INFRAHUB_API_RATE_PER_MIN` no `.env`. Fica `api_rate_limited` na Auditoria (no máximo uma vez por minuto).
- A assinatura pela página web não tem este limite.

**Verificar a configuração do servidor:** `python manage.py check_security` mostra OK / AVISO / ERRO (debug, chave secreta,
hosts, cookies e HTTPS, HSTS, base de dados, Django admin, chave de cifra, `web.config`, MFA, superadministradores sem MFA…) e
sai com erro se houver ERRO. Corra-o depois de cada atualização e quando mudar o `.env`.

**Vulnerabilidades nas bibliotecas:** `.\scripts\windows\Audit-Dependencies.ps1` (em `C:\certhub`, precisa de internet).
Usa o `pip-audit` num ambiente à parte e só lê o ambiente do InfraHub. Corra-o de tempos a tempos (ex.: todos os meses) e
sempre que houver notícia de uma falha grave numa biblioteca. Ao escrever isto, o `pip-audit` sobre o `requirements-prod.txt`
não encontrou vulnerabilidades conhecidas.
**Ainda por fazer (decisão sua):** cabeçalhos de segurança (CSP, etc.).

## 7. Cabeçalhos do navegador (CSP, HSTS e outros)

- **Content-Security-Policy** (`portal/csp.py`): o navegador só executa JavaScript do próprio site ou de `<script nonce="{{ csp_nonce }}">`
  (o nonce muda a cada pedido). Um script injetado (XSS) não o tem e é bloqueado. Regras: sem `onclick=` nos modelos (usar `data-*` e o
  script da `base.html`); todo o `<script>` inline leva `nonce="{{ csp_nonce }}"`. O Django admin fica fora (tem scripts próprios; só
  existe ligado em emergência). Se algo deixar de funcionar, `INFRAHUB_CSP_REPORT_ONLY=1` só regista no navegador (F12 → Consola).
- **HSTS**: 1 ano (`DJANGO_HSTS_SECONDS`, por defeito 31536000) quando `DJANGO_BEHIND_HTTPS=1`. Sem `includeSubDomains` nem preload.
  Depois de ativo, o navegador recusa HTTP neste endereço durante esse tempo: certifique-se de que o certificado HTTPS é renovado a tempo.
- **Referrer-Policy** `same-origin`, **Permissions-Policy** (câmara, microfone, localização… desligados), `X-Content-Type-Options: nosniff`.

