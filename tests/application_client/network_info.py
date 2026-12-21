"""Build a V1 network description with the public emulator issuer."""

from Crypto.Hash import SHA256
from Crypto.PublicKey import ECC
from Crypto.Signature import DSS


def make_test_network_info(chain_id: int, name: str, symbol: str) -> bytes:
    """Sign using the insecure scalar 1. The device validates the field contents."""
    if not 0 <= chain_id < 2**256:
        raise ValueError("Chain ID must fit a uint256")
    body = (b"\x01" + chain_id.to_bytes(32, "big") +
            bytes([len(name)]) + name.encode("ascii") +
            bytes([len(symbol)]) + symbol.encode("ascii"))
    digest = SHA256.new(b"QRL-NETWORK-INFO-V1" + body)
    key = ECC.construct(curve="P-256", d=1)
    return body + DSS.new(key, "deterministic-rfc6979", encoding="der").sign(digest)
