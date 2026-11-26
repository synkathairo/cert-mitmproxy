import logging

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import SignatureAlgorithmOID
from mitmproxy import ctx, tls

logger = logging.getLogger(__name__)

# Certificate signature OIDs associated with RSA.
# Discrete-log algorithms (EC/ECDSA, DSA, DH/DHE, ECDHE) are intentionally allowed.
BLOCKED_SIG_OIDS = {
    # RSA
    SignatureAlgorithmOID.RSA_WITH_MD5,
    SignatureAlgorithmOID.RSA_WITH_SHA1,
    SignatureAlgorithmOID.RSA_WITH_SHA224,
    SignatureAlgorithmOID.RSA_WITH_SHA256,
    SignatureAlgorithmOID.RSA_WITH_SHA384,
    SignatureAlgorithmOID.RSA_WITH_SHA512,
    SignatureAlgorithmOID.RSASSA_PSS,
}

# Tokens in OpenSSL/TLS cipher names that indicate RSA.
# Discrete-log key exchange / signatures (ECDHE, DHE, DH, ECDSA, DSA) are allowed.
BLOCKED_CIPHER_TOKENS = {
    "RSA",
}

# Restrict TLS 1.2 ciphersuites to strictly non-RSA options.
# Only discrete-log suites are allowed: ECDHE-ECDSA (EC DH key exchange +
# ECDSA cert), DHE-DSS (finite-field DH key exchange + DSA cert), and plain
# AES/ChaCha20 suites without RSA/DHE/DH key exchange. Any suite whose name
# carries the RSA token (RSA key exchange or RSA-signed certs) is excluded here
# so it never reaches the negotiated cipher check.
RESTRICTED_TLS12_CIPHERS = (
    "ECDHE-ECDSA-AES256-GCM-SHA384:"
    "ECDHE-ECDSA-AES128-GCM-SHA256:"
    "ECDHE-ECDSA-CHACHA20-POLY1305:"
    "ECDHE-ECDSA-AES256-SHA384:"
    "ECDHE-ECDSA-AES128-SHA256"
)


def _blocked_key_reason(pub_key) -> str | None:
    if isinstance(pub_key, rsa.RSAPublicKey):
        return f"RSA-{pub_key.key_size} public key"
    # EC/ECDSA, DSA, DH/ECDHE, Ed25519, and Ed448 keys are allowed.
    return None


def _cert_issue(cert_obj) -> str | None:
    x509_cert = (
        cert_obj
        if isinstance(cert_obj, x509.Certificate)
        else (getattr(cert_obj, "x509", None) or getattr(cert_obj, "_cert", None))
    )
    if x509_cert is None:
        return "missing X.509 certificate object"

    key_reason = _blocked_key_reason(x509_cert.public_key())
    if key_reason:
        return key_reason

    if x509_cert.signature_algorithm_oid in BLOCKED_SIG_OIDS:
        return f"blocked signature OID ({x509_cert.signature_algorithm_oid.dotted_string})"

    return None


def _cipher_blocked_reason(cipher_name: str) -> str | None:
    if not cipher_name:
        return None
    tokens = {
        part
        for raw in cipher_name.upper().replace("_", "-").split("-")
        for part in (raw, raw.rstrip("0123456789"))
        if part
    }
    matched = sorted(tokens & BLOCKED_CIPHER_TOKENS)
    if matched:
        return f"blocked cipher tokens ({', '.join(matched)}) in '{cipher_name}'"
    return None


class BlockRSAAllowDiscreteLog:
    """Block upstream TLS connections using RSA.

    Discrete-log algorithms (EC/ECDSA, DSA, DH/DHE, ECDHE) are allowed.
    """

    def load(self, loader) -> None:
        if "ciphers_server" in ctx.options:
            ctx.options.ciphers_server = RESTRICTED_TLS12_CIPHERS

    def tls_clienthello(self, data: tls.ClientHelloData) -> None:
        if "ciphers_server" in ctx.options and ctx.options.ciphers_server != RESTRICTED_TLS12_CIPHERS:
            ctx.options.ciphers_server = RESTRICTED_TLS12_CIPHERS
        data.establish_server_tls_first = True

    def tls_established_server(self, data: tls.TlsData) -> None:
        server = data.context.server
        host = server.sni or (server.address[0] if server.address else "unknown")

        cipher_name = getattr(data.conn, "cipher", "") or ""
        cipher_reason = _cipher_blocked_reason(cipher_name)
        if cipher_reason:
            logger.warning("BLOCKING %s: %s", host, cipher_reason)
            server.error = f"Blocked: {cipher_reason}"
            return

        certs = list(getattr(data.conn, "certificate_list", None) or ())
        peer_cert = getattr(data.conn, "peer_cert", None)
        if peer_cert and peer_cert not in certs:
            certs.insert(0, peer_cert)

        if not certs:
            logger.warning("BLOCKING %s: no certificates presented", host)
            server.error = "Blocked: no upstream certificates presented"
            return

        for idx, cert in enumerate(certs):
            issue = _cert_issue(cert)
            if issue:
                logger.warning("BLOCKING %s: cert[%d] has %s", host, idx, issue)
                server.error = f"Blocked: cert[{idx}] has {issue}"
                return

        logger.info("ALLOWING %s: no blocked RSA algorithms detected (%s)", host, cipher_name or "TLS")


addons = [BlockRSAAllowDiscreteLog()]
