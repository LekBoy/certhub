"""IP do cliente. Fonte única para a auditoria, o registo de logins e (mais tarde) o bloqueio de tentativas.

Atrás do IIS o `REMOTE_ADDR` seria sempre 127.0.0.1. O waitress corrige isto quando arranca com
`--trusted-proxy=127.0.0.1 --trusted-proxy-headers=x-forwarded-for` (ver web.config.example): só aceita o cabeçalho
`X-Forwarded-For` de um pedido que venha do IIS local e descarta-o em qualquer outro caso. Por isso aqui lemos apenas o
`REMOTE_ADDR` e nunca o cabeçalho diretamente (um cabeçalho do cliente não pode ser confiável).
"""
import ipaddress


def client_ip(request) -> str | None:
    raw = (request.META.get("REMOTE_ADDR") or "").strip()
    try:
        return str(ipaddress.ip_address(raw))
    except ValueError:
        return None
