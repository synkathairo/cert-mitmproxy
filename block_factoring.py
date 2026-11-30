import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import SignatureAlgorithmOID

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from _tls_policy import BaseTLSBlockAddon

# Certificate signature OIDs associated with RSA.
# Discrete-log algorithms (EC/ECDSA, DSA, DH/DHE, ECDHE) are intentionally allowed.
BLOCKED_SIG_OIDS = {
    SignatureAlgorithmOID.RSA_WITH_MD5,
    SignatureAlgorithmOID.RSA_WITH_SHA1,
    SignatureAlgorithmOID.RSA_WITH_SHA224,
    SignatureAlgorithmOID.RSA_WITH_SHA256,
    SignatureAlgorithmOID.RSA_WITH_SHA384,
    SignatureAlgorithmOID.RSA_WITH_SHA512,
    SignatureAlgorithmOID.RSASSA_PSS,
}

# Restrict TLS 1.2 ciphersuites to ECDHE-ECDSA so dual-cert TLS 1.2 servers
# select their ECDSA certificate rather than an RSA certificate.
RESTRICTED_TLS12_CIPHERS = (
    "ECDHE-ECDSA-AES256-GCM-SHA384:"
    "ECDHE-ECDSA-AES128-GCM-SHA256:"
    "ECDHE-ECDSA-CHACHA20-POLY1305:"
    "ECDHE-ECDSA-AES256-SHA384:"
    "ECDHE-ECDSA-AES128-SHA256"
)


class BlockRSAAllowDiscreteLog(BaseTLSBlockAddon):
    """Block upstream TLS connections that lack a valid non-RSA chain.

    Discrete-log algorithms (EC/ECDSA, DSA, DH/DHE, ECDHE) are allowed.
    """

    blocked_sig_oids = BLOCKED_SIG_OIDS
    blocked_cipher_tokens = {"RSA"}
    blocked_group_markers = ()
    restricted_tls12_ciphers = RESTRICTED_TLS12_CIPHERS
    policy_label = "RSA"

    @staticmethod
    def blocked_key_reason(pub_key) -> str | None:
        if isinstance(pub_key, rsa.RSAPublicKey):
            return f"RSA-{pub_key.key_size} public key"
        return None


addons = [BlockRSAAllowDiscreteLog()]
