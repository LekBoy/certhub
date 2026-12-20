import tempfile
from pathlib import Path

from . import signer
from .models import SigningCertificate, SigningRequest, SiteSettings


class RejectedUpload(Exception):
    pass


class LimitReached(RejectedUpload):
    pass


def validate_upload(uploaded, site: SiteSettings):
    name = Path(uploaded.name).name
    if Path(name).suffix.lower() not in site.extensions:
        raise RejectedUpload(f"Extensão não permitida. Permitidas: {', '.join(sorted(site.extensions))}")
    if uploaded.size > site.max_upload_mb * 1024 * 1024:
        raise RejectedUpload(f"Ficheiro excede {site.max_upload_mb} MB.")
    return name


def sign_upload(uploaded, user, certificate: SigningCertificate, via_api: bool, ip=None):
    """Assina o ficheiro e devolve (nome, bytes assinados, sha256). Regista sempre auditoria."""
    site = SiteSettings.load()
    try:
        if not certificate.usable_by(user):
            raise RejectedUpload("Não tem acesso a este certificado, ou o certificado não está válido.")
        if site.block_at_limit and certificate.limit_status == "reached":
            raise LimitReached("O limite anual de assinaturas deste certificado foi atingido.")
        name = validate_upload(uploaded, site)
    except RejectedUpload as exc:
        from portal.audit import record_event

        record_event(user, "file_sign_rejected", Path(uploaded.name).name,
                     f"{certificate.name} · {'API' if via_api else 'web'} · {exc}"[:500], ip, module="certhub")
        raise
    with tempfile.TemporaryDirectory(prefix="infrahub-sign-") as tmp:
        path = Path(tmp) / name
        with open(path, "wb") as f:
            for chunk in uploaded.chunks():
                f.write(chunk)
        record = SigningRequest(
            user=user, certificate=certificate, filename=name, size=uploaded.size,
            sha256_original=signer.sha256_file(path), via_api=via_api,
        )
        try:
            signer.sign_file(path, certificate)
        except signer.SigningError as exc:
            record.status, record.error = SigningRequest.Status.FAILED, str(exc)
            record.save()
            _audit(user, "file_sign_failed", record, ip, str(exc)[:300])
            raise
        record.sha256_signed = signer.sha256_file(path)
        record.status = SigningRequest.Status.OK
        record.save()
        _audit(user, "file_signed", record, ip)
        return name, path.read_bytes(), record.sha256_signed


def _audit(user, action, record, ip, error=""):
    from portal.audit import record_event

    detail = f"{record.certificate.name} · {'API' if record.via_api else 'web'} · sha256 {record.sha256_original[:16]}"
    record_event(user, action, record.filename, f"{detail} · {error}" if error else detail, ip, module="certhub")


def test_signing(certificate: SigningCertificate) -> str:
    """Assina um ficheiro de teste descartável. Não conta para o limite nem entra no histórico."""
    with tempfile.TemporaryDirectory(prefix="infrahub-test-") as tmp:
        path = Path(tmp) / "infrahub-test.ps1"
        path.write_text("Write-Output 'infrahub test'\n")
        return signer.sign_file(path, certificate) or "OK"
