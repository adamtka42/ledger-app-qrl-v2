"""Issuer-signed QNS attestations. Scalar 1 is public, test-only key material."""
import re
from Crypto.Hash import SHA256
from Crypto.PublicKey import ECC
from Crypto.Signature import DSS
from .contacts import contact_body

DOMAIN = b"QRL-TRUSTED-NAME-V1"


def name_body(chain_id: int, address: bytes, name: str, challenge: bytes) -> bytes:
    """Encode the V1 lowercase DNS-label subset; no resolver or network access."""
    label = r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?"
    if re.fullmatch(rf"{label}(?:\.{label})*\.qrl", name) is None:
        raise ValueError("Expected lowercase DNS-style labels ending in .qrl")
    if len(challenge) != 32:
        raise ValueError("Expected a 32-byte session challenge")
    return contact_body(chain_id, address, name) + challenge


def make_test_name(challenge: bytes, chain_id: int = 1, address: bytes = b"\x11" * 64,
                   name: str = "alice.qrl", *, scalar: int = 1) -> bytes:
    """Sign test data, without claiming the name actually exists in QRNS."""
    body = name_body(chain_id, address, name, challenge)
    signature = DSS.new(ECC.construct(curve="P-256", d=scalar),
                        "deterministic-rfc6979", encoding="der").sign(SHA256.new(DOMAIN + body))
    return body + signature
