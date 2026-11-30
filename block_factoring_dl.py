import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import dh, dsa, ec, ed448, ed25519, rsa
from cryptography.x509.oid import SignatureAlgorithmOID

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from _tls_policy import BaseTLSBlockAddon

# Certificate signature OIDs associated with RSA, ECDSA, or DSA.
BLOCKED_SIG_OIDS = {
    # RSA
    SignatureAlgorithmOID.RSA_WITH_MD5,
    SignatureAlgorithmOID.RSA_WITH_SHA1,
    SignatureAlgorithmOID.RSA_WITH_SHA224,
    SignatureAlgorithmOID.RSA_WITH_SHA256,
    SignatureAlgorithmOID.RSA_WITH_SHA384,
    SignatureAlgorithmOID.RSA_WITH_SHA512,
    SignatureAlgorithmOID.RSASSA_PSS,
    # ECDSA
    SignatureAlgorithmOID.ECDSA_WITH_SHA1,
    SignatureAlgorithmOID.ECDSA_WITH_SHA224,
    SignatureAlgorithmOID.ECDSA_WITH_SHA256,
    SignatureAlgorithmOID.ECDSA_WITH_SHA384,
    SignatureAlgorithmOID.ECDSA_WITH_SHA512,
    # DSA
    SignatureAlgorithmOID.DSA_WITH_SHA1,
    SignatureAlgorithmOID.DSA_WITH_SHA224,
    SignatureAlgorithmOID.DSA_WITH_SHA256,
}

# Tokens in OpenSSL/TLS cipher names that indicate RSA, ECDSA, DSA, or Diffie-Hellman (DH/ECDHE).
BLOCKED_CIPHER_TOKENS = {
    "RSA",
    "ECDSA",
    "DSA",
    "DH",
    "DHE",
    "ECDHE",
}


# Substrings in TLS 1.3 key-exchange group names that indicate classical/hybrid DH or ECDH.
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


class BlockRSAECDSAAndDiscreteLog(BaseTLSBlockAddon):
    """Block upstream TLS connections using RSA, ECDSA, DSA, or DH/ECDHE."""

    blocked_sig_oids = BLOCKED_SIG_OIDS
    blocked_cipher_tokens = BLOCKED_CIPHER_TOKENS
    blocked_group_markers = BLOCKED_GROUP_MARKERS
    safe_group_markers = ("mlkem", "kyber", "frodo", "saber", "ntru", "newhope")
    restricted_tls12_ciphers = None
    policy_label = "RSA/ECDSA/DSA/DH"

    @staticmethod
    def blocked_key_reason(pub_key) -> str | None:
        if isinstance(pub_key, rsa.RSAPublicKey):
            return f"RSA-{pub_key.key_size} public key"
        if isinstance(pub_key, ec.EllipticCurvePublicKey):
            return f"ECDSA/EC public key ({pub_key.curve.name})"
        if isinstance(pub_key, dsa.DSAPublicKey):
            return f"DSA-{pub_key.key_size} public key"
        if isinstance(pub_key, dh.DHPublicKey):
            return f"DH-{pub_key.key_size} public key"
        # Ed25519 / Ed448 are Edwards-curve keys; allowed here.
        if isinstance(pub_key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
            return None
        return None


addons = [BlockRSAECDSAAndDiscreteLog()]
