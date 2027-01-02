"""Content-Security-Policy com nonce por pedido, mais Permissions-Policy.

Só corre JavaScript que venha de ficheiros do próprio site ou de <script nonce="{{ csp_nonce }}"> nos modelos: um
script injetado (XSS) não tem o nonce e o navegador recusa-o. Estilos inline continuam permitidos (há `style=` em
poucos sítios; não executam código). O Django admin tem scripts inline próprios e fica fora desta política (só existe
ligado em emergência, com MFA). INFRAHUB_CSP_REPORT_ONLY=1 só regista as violações no navegador, sem bloquear
(para testar); INFRAHUB_CSP=0 desliga.
"""
import secrets

from django.conf import settings

PERMISSIONS_POLICY = "camera=(), microphone=(), geolocation=(), payment=(), usb=()"


def build_policy(nonce: str) -> str:
    return "; ".join([
        "default-src 'self'",
        f"script-src 'self' 'nonce-{nonce}'",
        "style-src 'self' 'unsafe-inline'",
        "img-src 'self' data:",  # data: por causa do código QR do MFA (SVG embebido)
        "font-src 'self'",
        "connect-src 'self'",
        "object-src 'none'",
        "base-uri 'self'",
        "form-action 'self'",
        "frame-ancestors 'none'",
    ])


class CSPMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        request.csp_nonce = secrets.token_urlsafe(16)
        response = self.get_response(request)
        response.setdefault("Permissions-Policy", PERMISSIONS_POLICY)
        if settings.CSP_ENABLED and not request.path.startswith("/admin/") and "Content-Security-Policy" not in response:
            header = "Content-Security-Policy-Report-Only" if settings.CSP_REPORT_ONLY else "Content-Security-Policy"
            response[header] = build_policy(request.csp_nonce)
        return response


def nonce(request):
    """Context processor: {{ csp_nonce }} nos modelos."""
    return {"csp_nonce": getattr(request, "csp_nonce", "")}
