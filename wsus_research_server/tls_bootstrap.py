from __future__ import annotations

import ipaddress
import os
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def _environment_flag(name: str, *, default: bool = False) -> bool:
    value = os.environ.get(name)
    if value is None:
        return default
    normalized = value.strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off"}:
        return False
    raise ValueError(f"{name} must be true or false")


def _atomic_write(path: Path, data: bytes, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.", dir=path.parent
    )
    temporary_path = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary_path, mode)
        os.replace(temporary_path, path)
    finally:
        temporary_path.unlink(missing_ok=True)


def _validate_certificate_pair(cert_path: Path, key_path: Path) -> None:
    certificate = x509.load_pem_x509_certificate(cert_path.read_bytes())
    private_key = serialization.load_pem_private_key(
        key_path.read_bytes(), password=None
    )
    certificate_public_key = certificate.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    private_public_key = private_key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    if certificate_public_key != private_public_key:
        raise ValueError(
            f"TLS certificate and key do not match: {cert_path}, {key_path}"
        )


def ensure_self_signed_certificate(
    cert_path: Path,
    key_path: Path,
    *,
    common_name: str,
    additional_dns_names: tuple[str, ...] = (),
) -> bool:
    cert_exists = cert_path.is_file()
    key_exists = key_path.is_file()
    if cert_exists != key_exists:
        raise FileNotFoundError(
            "Refusing to replace an incomplete TLS certificate pair; either restore or remove "
            f"both files: {cert_path}, {key_path}"
        )
    if cert_exists:
        _validate_certificate_pair(cert_path, key_path)
        return False

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.now(UTC)
    dns_names = tuple(
        dict.fromkeys(
            name.strip()
            for name in (common_name, "localhost", *additional_dns_names)
            if name.strip()
        )
    )
    subject_alt_names: list[x509.GeneralName] = [
        x509.DNSName(name) for name in dns_names
    ]
    subject_alt_names.extend(
        x509.IPAddress(ipaddress.ip_address(address))
        for address in ("127.0.0.1", "::1")
    )
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=None,
                decipher_only=None,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
        .add_extension(x509.SubjectAlternativeName(subject_alt_names), critical=False)
        .sign(private_key, hashes.SHA256())
    )
    private_key_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    certificate_bytes = certificate.public_bytes(serialization.Encoding.PEM)
    _atomic_write(key_path, private_key_bytes, 0o600)
    _atomic_write(cert_path, certificate_bytes, 0o644)
    _validate_certificate_pair(cert_path, key_path)
    return True


def _required_path(name: str) -> Path:
    value = os.environ.get(name)
    if not value:
        raise ValueError(f"{name} must be set for TLS certificate bootstrap")
    return Path(value)


def main() -> None:
    generate = _environment_flag("WSUS_RESEARCH_GENERATE_SELF_SIGNED_CERTS")
    pairs = (
        (
            "WSUS",
            _required_path("WSUS_RESEARCH_TLS_CERT"),
            _required_path("WSUS_RESEARCH_TLS_KEY"),
            os.environ.get("WSUS_RESEARCH_TLS_DNS_NAME", "wsus-research.local"),
            ("wsus-research-server",),
        ),
        (
            "administrative",
            _required_path("WSUS_RESEARCH_ADMIN_TLS_CERT"),
            _required_path("WSUS_RESEARCH_ADMIN_TLS_KEY"),
            os.environ.get("WSUS_RESEARCH_ADMIN_TLS_DNS_NAME", "localhost"),
            ("wsus-research-server",),
        ),
    )
    for label, cert_path, key_path, common_name, additional_dns_names in pairs:
        if generate:
            generated = ensure_self_signed_certificate(
                cert_path,
                key_path,
                common_name=common_name,
                additional_dns_names=additional_dns_names,
            )
            action = "Generated evaluation-only" if generated else "Validated existing"
            print(f"{action} {label} TLS certificate: {cert_path}")
        else:
            if not cert_path.is_file() or not key_path.is_file():
                raise FileNotFoundError(
                    f"Missing {label} TLS certificate or key in the certificate mount: "
                    f"{cert_path}, {key_path}. Supply both files or set "
                    "WSUS_RESEARCH_GENERATE_SELF_SIGNED_CERTS=true for evaluation use."
                )
            _validate_certificate_pair(cert_path, key_path)
            print(f"Validated supplied {label} TLS certificate: {cert_path}")


if __name__ == "__main__":
    main()
