import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.x509.oid import SignatureAlgorithmOID

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from _tls_policy import BaseTLSBlockAddon

# Certificate signature OIDs associated with lattice-based signatures (ML-DSA).
BLOCKED_SIG_OIDS = {
    SignatureAlgorithmOID.ML_DSA_44,
    SignatureAlgorithmOID.ML_DSA_65,
    SignatureAlgorithmOID.ML_DSA_87,
}

# Tokens in cipher names that indicate lattice-based algorithms.
BLOCKED_CIPHER_TOKENS = {
    "MLKEM",
    "MLDSA",
    "KYBER",
    "DILITHIUM",
    "FALCON",
    "FRODO",
    "SABER",
    "NTRU",
    "NEWHOPE",
}

# Substrings in TLS 1.3 key-exchange group names that indicate lattice KEMs
# (including hybrids such as X25519MLKEM768).
BLOCKED_GROUP_MARKERS = (
    "mlkem",
    "kyber",
    "frodo",
    "saber",
    "ntru",
    "newhope",
)

_MLDSA_PUB_KEY_TYPES = (
    mldsa.MLDSA44PublicKey,
    mldsa.MLDSA65PublicKey,
    mldsa.MLDSA87PublicKey,
)


class BlockLattice(BaseTLSBlockAddon):
    """Block upstream TLS connections using lattice-based cryptography."""

    blocked_sig_oids = BLOCKED_SIG_OIDS
    blocked_cipher_tokens = BLOCKED_CIPHER_TOKENS
    blocked_group_markers = BLOCKED_GROUP_MARKERS
    safe_group_markers = (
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
    )
    restricted_tls12_ciphers = None
    policy_label = "lattice"

    @staticmethod
    def blocked_key_reason(pub_key) -> str | None:
        if isinstance(pub_key, _MLDSA_PUB_KEY_TYPES):
            return f"{type(pub_key).__name__} public key"
        return None


addons = [BlockLattice()]
