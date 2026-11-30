import ipaddress
import logging
import os
import ssl
from collections.abc import Callable
from pathlib import Path

from cryptography import x509
from cryptography.x509 import verification
from mitmproxy import ctx, tls

logger = logging.getLogger(__name__)


def _to_x509(cert_obj) -> x509.Certificate | None:
    if isinstance(cert_obj, x509.Certificate):
        return cert_obj
    to_crypto = getattr(cert_obj, "to_cryptography", None)
    if callable(to_crypto):
        return to_crypto()
    return None


def cert_issue(
    cert_obj,
    blocked_key_fn: Callable[[object], str | None],
    blocked_sig_oids: set[x509.ObjectIdentifier],
) -> str | None:
    """Return a human-readable reason if the certificate uses a blocked key or signature algorithm."""
    x509_cert = _to_x509(cert_obj)
    if x509_cert is None:
        return "missing X.509 certificate object"

    key_reason = blocked_key_fn(x509_cert.public_key())
    if key_reason:
        return key_reason

    if x509_cert.signature_algorithm_oid in blocked_sig_oids:
        return f"blocked signature OID ({x509_cert.signature_algorithm_oid.dotted_string})"

    return None


def cipher_blocked_reason(cipher_name: str, blocked_tokens: set[str]) -> str | None:
    """Return a reason if any token in the negotiated cipher name is blocked."""
    if not cipher_name:
        return None
    tokens = {
        part
        for raw in cipher_name.upper().replace("_", "-").split("-")
        for part in (raw, raw.rstrip("0123456789"))
        if part
    }
    matched = sorted(tokens & blocked_tokens)
    if matched:
        return f"blocked cipher tokens ({', '.join(matched)}) in '{cipher_name}'"
    return None


def group_blocked_reason(
    group_name: str | None,
    blocked_markers: tuple[str, ...],
    safe_markers: tuple[str, ...] = (),
) -> str | None:
    """Return a reason if a TLS key-exchange group is blocked and lacks a safe hybrid component."""
    if not group_name or not blocked_markers:
        return None
    lowered = group_name.lower()
    if any(safe in lowered for safe in safe_markers):
        return None
    if any(marker in lowered for marker in blocked_markers):
        return f"blocked key-exchange group '{group_name}'"
    return None


def _load_pem_certs_from_file(path: Path) -> list[x509.Certificate]:
    try:
        data = path.read_bytes()
    except OSError as exc:
        logger.warning("Failed to read CA file %s: %s", path, exc)
        return []
    try:
        return x509.load_pem_x509_certificates(data)
    except ValueError as exc:
        logger.warning("Failed to parse CA file %s: %s", path, exc)
        return []


def load_safe_cas(
    blocked_key_fn: Callable[[object], str | None],
    blocked_sig_oids: set[x509.ObjectIdentifier],
) -> list[x509.Certificate]:
    """Load mitmproxy's trusted upstream CAs and keep only non-blocked ones."""
    raw_cas: list[x509.Certificate] = []

    ca_file = getattr(ctx.options, "ssl_verify_upstream_trusted_ca", None)
    ca_dir = getattr(ctx.options, "ssl_verify_upstream_trusted_confdir", None)

    if ca_file:
        raw_cas.extend(_load_pem_certs_from_file(Path(ca_file)))
    elif ca_dir:
        for entry in sorted(Path(ca_dir).iterdir()):
            if entry.is_file() and entry.suffix.lower() in {".pem", ".crt"}:
                raw_cas.extend(_load_pem_certs_from_file(entry))
    else:
        default_paths: list[Path] = []
        try:
            import certifi

            default_paths.append(Path(certifi.where()))
        except ImportError:
            pass
        env_ca = os.environ.get("SSL_CERT_FILE")
        if env_ca:
            default_paths.append(Path(env_ca))
        cafile = ssl.get_default_verify_paths().cafile
        if cafile:
            default_paths.append(Path(cafile))

        for path in default_paths:
            if path.is_file():
                raw_cas = _load_pem_certs_from_file(path)
                if raw_cas:
                    break

    return [
        ca for ca in raw_cas if cert_issue(ca, blocked_key_fn, blocked_sig_oids) is None
    ]


def _build_subject(host: str) -> verification.Subject:
    try:
        return verification.IPAddress(ipaddress.ip_address(host))
    except ValueError:
        return verification.DNSName(host)


def _has_verified_fallback_chain(
    leaf: x509.Certificate,
    safe_intermediates: list[x509.Certificate],
    safe_cas: list[x509.Certificate],
) -> bool:
    """Fallback chain check for non-WebPKI-default algorithms (e.g. Ed25519/Ed448)."""
    safe_ca_set = set(safe_cas)
    pool = list(safe_intermediates) + list(safe_cas)
    visited: set[x509.Certificate] = set()

    def _walk(cert: x509.Certificate) -> bool:
        if cert in safe_ca_set:
            return True
        if cert in visited:
            return False
        visited.add(cert)
        for candidate in pool:
            if candidate.subject != cert.issuer:
                continue
            try:
                cert.verify_directly_issued_by(candidate)
            except Exception:
                continue
            if _walk(candidate):
                return True
        return False

    return _walk(leaf)


def verify_safe_chain(
    certs: list[x509.Certificate],
    host: str,
    safe_cas: list[x509.Certificate],
    blocked_key_fn: Callable[[object], str | None],
    blocked_sig_oids: set[x509.ObjectIdentifier],
) -> str | None:
    """Return None if at least one valid, non-blocked chain exists; else return a reason."""
    leaf = certs[0]
    leaf_issue = cert_issue(leaf, blocked_key_fn, blocked_sig_oids)
    if leaf_issue:
        return f"cert[0] has {leaf_issue}"

    safe_intermediates = [
        c for c in certs[1:] if cert_issue(c, blocked_key_fn, blocked_sig_oids) is None
    ]

    if not safe_cas:
        return "no trusted non-blocked root CAs available"

    try:
        subject = _build_subject(host)
        verifier = (
            verification.PolicyBuilder()
            .store(verification.Store(safe_cas))
            .build_server_verifier(subject)
        )
        verifier.verify(leaf, safe_intermediates)
        return None
    except Exception as exc:
        msg = str(exc)
        if "Forbidden public key algorithm" in msg or "unsupported" in msg.lower():
            if _has_verified_fallback_chain(leaf, safe_intermediates, safe_cas):
                return None
        return f"no valid non-blocked certificate chain ({exc})"


class BaseTLSBlockAddon:
    """Base mitmproxy addon that blocks upstream TLS connections using disallowed algorithms."""

    blocked_sig_oids: set[x509.ObjectIdentifier] = set()
    blocked_cipher_tokens: set[str] = set()
    blocked_group_markers: tuple[str, ...] = ()
    safe_group_markers: tuple[str, ...] = ()
    restricted_tls12_ciphers: str | None = None
    policy_label: str = "blocked"

    def __init__(self) -> None:
        self._safe_cas: list[x509.Certificate] | None = None
        self._ca_source_key: tuple[object, object] | None = None

    @staticmethod
    def blocked_key_reason(pub_key) -> str | None:
        return None

    def _get_safe_cas(self) -> list[x509.Certificate]:
        source_key = (
            getattr(ctx.options, "ssl_verify_upstream_trusted_ca", None),
            getattr(ctx.options, "ssl_verify_upstream_trusted_confdir", None),
        )
        if self._safe_cas is None or self._ca_source_key != source_key:
            self._safe_cas = load_safe_cas(self.blocked_key_reason, self.blocked_sig_oids)
            self._ca_source_key = source_key
        return self._safe_cas

    def _apply_cipher_option(self) -> None:
        if self.restricted_tls12_ciphers is None:
            return
        if (
            "ciphers_server" in ctx.options
            and ctx.options.ciphers_server != self.restricted_tls12_ciphers
        ):
            ctx.options.ciphers_server = self.restricted_tls12_ciphers

    def load(self, loader) -> None:
        self._apply_cipher_option()

    def tls_clienthello(self, data: tls.ClientHelloData) -> None:
        self._apply_cipher_option()
        data.establish_server_tls_first = True

    def tls_established_server(self, data: tls.TlsData) -> None:
        server = data.context.server
        host = server.sni or (server.address[0] if server.address else "unknown")

        cipher_name = getattr(data.conn, "cipher", "") or ""
        cipher_reason = cipher_blocked_reason(cipher_name, self.blocked_cipher_tokens)
        if cipher_reason:
            logger.warning("BLOCKING %s: %s", host, cipher_reason)
            server.error = f"Blocked: {cipher_reason}"
            return

        if self.blocked_group_markers and data.ssl_conn is not None:
            get_group = getattr(data.ssl_conn, "get_group_name", None)
            group_name = get_group() if callable(get_group) else None
            group_reason = group_blocked_reason(
                group_name, self.blocked_group_markers, self.safe_group_markers
            )
            if group_reason:
                logger.warning("BLOCKING %s: %s (%s)", host, group_reason, cipher_name or "TLS")
                server.error = f"Blocked: {group_reason}"
                return

        raw_certs = list(getattr(data.conn, "certificate_list", None) or ())
        x509_certs = [c for c in (_to_x509(raw) for raw in raw_certs) if c is not None]
        if not x509_certs:
            logger.warning("BLOCKING %s: no certificates presented", host)
            server.error = "Blocked: no upstream certificates presented"
            return

        chain_reason = verify_safe_chain(
            x509_certs,
            host,
            self._get_safe_cas(),
            self.blocked_key_reason,
            self.blocked_sig_oids,
        )
        if chain_reason:
            logger.warning("BLOCKING %s: %s", host, chain_reason)
            server.error = f"Blocked: {chain_reason}"
            return

        logger.info(
            "ALLOWING %s: valid non-%s chain (%s)",
            host,
            self.policy_label,
            cipher_name or "TLS",
        )
