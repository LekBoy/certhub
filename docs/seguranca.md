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
