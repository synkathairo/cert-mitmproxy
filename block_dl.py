import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import dh, dsa, ec, ed448, ed25519
from cryptography.x509.oid import SignatureAlgorithmOID

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from _tls_policy import BaseTLSBlockAddon

# Certificate signature OIDs associated with discrete-log algorithms
# (ECDSA, DSA, Ed25519, Ed448). Factoring (RSA) and PQC algorithms are allowed.
BLOCKED_SIG_OIDS = {
    # ECDSA
    SignatureAlgorithmOID.ECDSA_WITH_SHA1,
    SignatureAlgorithmOID.ECDSA_WITH_SHA224,
    SignatureAlgorithmOID.ECDSA_WITH_SHA256,
    SignatureAlgorithmOID.ECDSA_WITH_SHA384,
    SignatureAlgorithmOID.ECDSA_WITH_SHA512,
    SignatureAlgorithmOID.ECDSA_WITH_SHA3_224,
    SignatureAlgorithmOID.ECDSA_WITH_SHA3_256,
    SignatureAlgorithmOID.ECDSA_WITH_SHA3_384,
    SignatureAlgorithmOID.ECDSA_WITH_SHA3_512,
    # DSA
    SignatureAlgorithmOID.DSA_WITH_SHA1,
    SignatureAlgorithmOID.DSA_WITH_SHA224,
    SignatureAlgorithmOID.DSA_WITH_SHA256,
    SignatureAlgorithmOID.DSA_WITH_SHA384,
    SignatureAlgorithmOID.DSA_WITH_SHA512,
    # EdDSA
    SignatureAlgorithmOID.ED25519,
    SignatureAlgorithmOID.ED448,
}

# Tokens in OpenSSL/TLS cipher names that indicate discrete-log key exchange or signatures.
BLOCKED_CIPHER_TOKENS = {
    "ECDSA",
    "DSA",
    "DH",
    "DHE",
    "ECDHE",
}

# Substrings in TLS 1.3 key-exchange group names that indicate discrete-log DH or ECDH.
BLOCKED_GROUP_MARKERS = (
    "x25519",
    "x448",
    "secp",
    "p-256",
    "p-384",
    "p-521",
    "p256",
    "p384",
    "p521",
    "brainpool",
    "ffdhe",
    "ecdh",
    "dhe",
)

# Restrict TLS 1.2 ciphersuites to static RSA key-exchange suites (no ECDHE/DHE/ECDSA/DSA).
RESTRICTED_TLS12_CIPHERS = "AES256-GCM-SHA384:AES128-GCM-SHA256:AES256-SHA256:AES128-SHA256"


class BlockDiscreteLog(BaseTLSBlockAddon):
    """Block upstream TLS connections relying on discrete-log algorithms."""

    blocked_sig_oids = BLOCKED_SIG_OIDS
    blocked_cipher_tokens = BLOCKED_CIPHER_TOKENS
    blocked_group_markers = BLOCKED_GROUP_MARKERS
    safe_group_markers = ("mlkem", "kyber", "frodo", "saber", "ntru", "newhope")
    restricted_tls12_ciphers = RESTRICTED_TLS12_CIPHERS
    policy_label = "discrete-log"

    @staticmethod
    def blocked_key_reason(pub_key) -> str | None:
        if isinstance(pub_key, ec.EllipticCurvePublicKey):
            return f"ECDSA/EC public key ({pub_key.curve.name})"
        if isinstance(pub_key, dsa.DSAPublicKey):
            return f"DSA-{pub_key.key_size} public key"
        if isinstance(pub_key, dh.DHPublicKey):
            return f"DH-{pub_key.key_size} public key"
        if isinstance(pub_key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
            return f"{type(pub_key).__name__} public key"
        return None


addons = [BlockDiscreteLog()]
