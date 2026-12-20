from urllib.parse import urlencode

from django.core.paginator import Paginator

PER_PAGE = 25


def paginate(request, items, per_page: int = PER_PAGE, param: str = "page"):
    """Devolve (página, keep). `keep` são os restantes parâmetros do pedido (filtros), para os links de navegação
    e de exportação; o parâmetro da página nunca entra."""
    page = Paginator(items, per_page).get_page(request.GET.get(param))
    keep = urlencode([(k, v) for k in request.GET for v in request.GET.getlist(k) if k != param and v != ""])
    return page, keep
