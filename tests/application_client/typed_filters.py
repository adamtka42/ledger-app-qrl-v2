"""Authenticated top-level typed-data formats; never a host-provided digest to sign."""
from enum import IntEnum
import re
from Crypto.Hash import SHA256
from Crypto.PublicKey import ECC
from Crypto.Signature import DSS
from .typed_data import typed_data_binding_hashes

DOMAIN = b"QRL-TYPED-FILTER-V1"
MAX_FILTERS = 4
MAX_TEXT = 24


class Format(IntEnum):
    RAW = 1
    AMOUNT = 2
    DATETIME = 3


def _text(value, label=False, empty=False):
    pattern = r"[A-Za-z][A-Za-z0-9 _-]*" if label else r"[A-Za-z_][A-Za-z0-9_]*"
    if value == "" and empty:
        return b"\0"
    if not isinstance(value, str) or not 1 <= len(value) <= MAX_TEXT or re.fullmatch(pattern, value) is None:
        raise ValueError("Invalid filter text")
    if label and value.endswith(" "):
        raise ValueError("Filter labels cannot end in spaces")
    encoded = value.encode("ascii")
    return bytes([len(encoded)]) + encoded


def filter_body(document, field, kind, label, token_field=""):
    if kind not in (Format.RAW, Format.AMOUNT, Format.DATETIME):
        raise ValueError("Unsupported typed-data format")
    schema, domain = typed_data_binding_hashes(document)
    body = b"\x01" + schema + domain + _text(field) + bytes([kind]) + _text(label, label=True)
    if kind == Format.AMOUNT:
        body += _text(token_field, empty=True)
    elif token_field:
        raise ValueError("Only amount fields can reference a token")
    return body


def sign_filter(body, key):
    if not key.has_private() or key.curve != "NIST P-256":
        raise ValueError("Expected a private P-256 filter issuer key")
    signature = DSS.new(key, "deterministic-rfc6979", encoding="der").sign(SHA256.new(DOMAIN + body))
    if len(body) + len(signature) > 255:
        raise ValueError("Filter record exceeds a short APDU")
    return body + signature


def make_test_filter(document, field, kind, label, token_field="", *, scalar=1):
    """Public INSECURE issuer, accepted only by explicitly configured emulator builds."""
    return sign_filter(filter_body(document, field, kind, label, token_field),
                       ECC.construct(curve="P-256", d=scalar))
