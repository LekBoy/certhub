"""Apresentação dos módulos e da Administração: nome, imagem e ordem, alteráveis pelo administrador."""
import io

from django.templatetags.static import static
from django.urls import reverse

from . import modules
from .models import ModuleState

ADMIN_KEY = "admin"
ADMIN_NAME = "Administração"
ADMIN_IMAGE = "img/modules/admin.svg"
MAX_UPLOAD = 1024 * 1024  # 1 MB
MAX_NAME = 40
SIZE = (640, 400)  # 16:10
FORMATS = {"PNG", "JPEG", "WEBP"}  # nunca SVG (pode conter scripts)


class ImageError(ValueError):
    pass


def default_keys() -> list[str]:
    return [m.key for m in modules.all_modules()] + [ADMIN_KEY]


def _states() -> dict[str, ModuleState]:
    return {s.key: s for s in ModuleState.objects.defer("image_data")}


def presentation() -> dict[str, dict]:
    """Por chave: name, original_name, image (url), has_custom_image, position. Já ordenado por `order`."""
    states = _states()
    out = {}
    for i, key in enumerate(default_keys()):
        m = modules.get(key)
        original = m.name if m else ADMIN_NAME
        st = states.get(key)
        custom = bool(st and st.image_updated_at)
        if custom:
            image = f"{reverse('portal:module_image', args=[key])}?v={int(st.image_updated_at.timestamp())}"
        else:
            static_path = m.image if m else ADMIN_IMAGE
            image = static(static_path) if static_path else None
        out[key] = {
            "key": key, "name": (st.display_name if st and st.display_name else original), "original_name": original,
            "image": image, "has_custom_image": custom,
            "position": st.position if st and st.position is not None else 1000 + i, "default_index": i,
        }
    return out


def order(pres: dict[str, dict] | None = None) -> list[str]:
    pres = pres or presentation()
    return [k for k, _ in sorted(pres.items(), key=lambda kv: (kv[1]["position"], kv[1]["default_index"]))]


def display_names() -> dict[str, str]:
    return {k: v["name"] for k, v in presentation().items()}


def clean_name(raw: str, key: str) -> str:
    """Devolve o nome limpo ('' = repor o original). Levanta ValueError se já estiver em uso."""
    name = " ".join((raw or "").split())[:MAX_NAME]
    pres = presentation()
    if name and name.casefold() == pres[key]["original_name"].casefold():
        return ""
    if name:
        for k, v in pres.items():
            if k != key and v["name"].casefold() == name.casefold():
                raise ValueError("Já existe um módulo com esse nome.")
    return name


def process_image(uploaded) -> bytes:
    """Valida e volta a codificar a imagem (remove metadados e qualquer conteúdo escondido). Devolve WebP 640×400."""
    from PIL import Image, ImageOps, UnidentifiedImageError

    if uploaded.size > MAX_UPLOAD:
        raise ImageError("A imagem excede 1 MB.")
    try:
        img = Image.open(uploaded)
        if img.format not in FORMATS:
            raise ImageError("Formato não permitido. Use PNG, JPG ou WebP.")
        if img.width * img.height > 25_000_000:
            raise ImageError("A imagem é demasiado grande (máx. 25 megapixéis).")
        if img.width < 320 or img.height < 200:
            raise ImageError("A imagem é demasiado pequena (mínimo 320×200).")
        img.load()
    except ImageError:
        raise
    except (UnidentifiedImageError, OSError, Image.DecompressionBombError, SyntaxError, ValueError):
        raise ImageError("Ficheiro de imagem inválido.")
    img = ImageOps.exif_transpose(img)
    img = ImageOps.fit(img.convert("RGBA" if "A" in img.getbands() else "RGB"), SIZE, Image.LANCZOS)
    buf = io.BytesIO()
    img.save(buf, "WEBP", quality=85)
    return buf.getvalue()
