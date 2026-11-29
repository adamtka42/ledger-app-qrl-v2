"""Wire format for user-approved contacts; only the device can authenticate a receipt."""
from dataclasses import dataclass
import string

NAME_MAX = 24
PROOF_LEN = 32
FIXED_LEN = 98
DOMAIN = b"QRL-CONTACT-PROOF-V1"


def contact_body(chain_id: int, address: bytes, name: str) -> bytes:
    """Encode a canonical registration body; no keys or proofs are generated here."""
    alphanumeric = string.ascii_letters + string.digits
    if not 0 < chain_id < 2**256 or len(address) != 64:
        raise ValueError("Expected a nonzero uint256 network and a 64-byte address")
    if not 1 <= len(name) <= NAME_MAX or name[0] not in alphanumeric or name[-1] not in alphanumeric:
        raise ValueError("A contact name must have 1-24 ASCII characters and alphanumeric ends")
    if any(c not in alphanumeric + " ._-" for c in name):
        raise ValueError("Unsupported contact name character")
    return b"\x01" + chain_id.to_bytes(32, "big") + address + bytes([len(name)]) + name.encode("ascii")


@dataclass(frozen=True)
class ContactReceipt:
    """A wallet-stored body/proof pair, not an on-device database entry."""
    body: bytes
    proof: bytes

    def payload(self) -> bytes:
        if len(self.proof) != PROOF_LEN:
            raise ValueError("Expected a 32-byte contact proof")
        if len(self.body) < FIXED_LEN + 1 or self.body[0] != 1:
            raise ValueError("Invalid contact body")
        name = self.body[FIXED_LEN:].decode("ascii")
        expected = contact_body(int.from_bytes(self.body[1:33], "big"), self.body[33:97], name)
        if self.body != expected:
            raise ValueError("Noncanonical contact body")
        return self.body + self.proof
