"""Signed descriptors for a deliberately restricted static QRVM ABI profile."""
from dataclasses import dataclass
from enum import IntEnum
import re
from typing import Sequence, Tuple, Union

from Crypto.Hash import SHA256, keccak
from Crypto.PublicKey import ECC
from Crypto.Signature import DSS

DOMAIN = b"QRL-CONTRACT-DESCRIPTOR-V1"
DOMAIN_V2 = b"QRL-CONTRACT-DESCRIPTOR-V2"
TOKEN_SELF = 255
DATETIME_MAX = 253402300799
ENUM_MAX_CHOICES = 4
VERSION_V1 = 1
VERSION_V2 = 2
SHORT_APDU_MAX = 255
DER_SIGNATURE_MAX = 72
BODY_MAX_V1 = 1 + 32 + 64 + 4 + 1 + 24 + 1 + 3 * (2 + 12)
BODY_MAX_V2 = SHORT_APDU_MAX - DER_SIGNATURE_MAX
TEST_CONTRACT = bytes.fromhex("44" * 64)
SELECTOR = keccak.new(digest_bits=256, data=b"configureAccount(address,uint256,bool)").digest()[:4]


class FieldKind(IntEnum):
    ADDRESS = 1
    UINT256 = 2
    BOOL = 3
    TOKEN_AMOUNT = 4
    DATETIME = 5
    ENUM = 6


@dataclass(frozen=True)
class Field:
    """One signed field; token_index references an address argument or the target."""
    kind: int
    label: str
    token_index: int = TOKEN_SELF
    choices: Tuple[Tuple[int, str], ...] = ()


FieldSpec = Union[Tuple[int, str], Field]


def _field(spec: FieldSpec) -> Field:
    return spec if isinstance(spec, Field) else Field(*spec)


FIELDS = ((FieldKind.ADDRESS, "Owner"),
          (FieldKind.UINT256, "Limit"), (FieldKind.BOOL, "Enabled"))


def _text(value: str, maximum: int) -> bytes:
    if not 1 <= len(value) <= maximum or re.fullmatch(r"[A-Za-z][A-Za-z0-9 _-]*", value) is None:
        raise ValueError("Descriptor text must start with a letter and use safe ASCII characters")
    if value.endswith(" "):
        raise ValueError("Trailing spaces are not supported")
    encoded = value.encode("ascii")
    return bytes([len(encoded)]) + encoded


def _enum_choices(choices: Tuple[Tuple[int, str], ...]) -> bytes:
    if not 1 <= len(choices) <= ENUM_MAX_CHOICES:
        raise ValueError("Expected one to four enum choices")
    previous, captions = -1, set()
    encoded = bytes([len(choices)])
    for value, label in choices:
        if not previous < value <= 255 or label in captions:
            raise ValueError("Enum codes must increase and captions must be unique")
        encoded += bytes([value]) + _text(label, 12)
        previous = value
        captions.add(label)
    return encoded


def _field_format(field: Field, fields: Sequence[Field]) -> bytes:
    if field.kind != FieldKind.ENUM and field.choices:
        raise ValueError("Choices are only valid for enums")
    if field.kind != FieldKind.TOKEN_AMOUNT and field.token_index != TOKEN_SELF:
        raise ValueError("Token reference is only valid for amounts")
    if field.kind == FieldKind.TOKEN_AMOUNT:
        if field.token_index != TOKEN_SELF and not (
                0 <= field.token_index < len(fields) and
                fields[field.token_index].kind == FieldKind.ADDRESS):
            raise ValueError("Token reference must identify an address field or the target")
        return bytes([field.token_index])
    if field.kind == FieldKind.ENUM:
        return _enum_choices(field.choices)
    return b""


def descriptor_body(chain_id: int = 1, contract: bytes = TEST_CONTRACT,
                    selector: bytes = SELECTOR, operation: str = "Configure account",
                    fields: Sequence[FieldSpec] = FIELDS, *, version: int = VERSION_V1) -> bytes:
    if not 0 < chain_id < 2**256 or len(contract) != 64 or not any(contract) or len(selector) != 4:
        raise ValueError("Expected positive Chain ID, nonzero 64-byte contract and four-byte selector")
    if not 1 <= len(fields) <= 3:
        raise ValueError("Expected one to three ordered static fields")
    if version not in (VERSION_V1, VERSION_V2):
        raise ValueError("Unsupported descriptor version")
    parsed = [_field(spec) for spec in fields]
    body = bytes([version]) + chain_id.to_bytes(32, "big") + contract + selector + _text(operation, 24)
    body += bytes([len(fields)])
    total_choices = sum(len(field.choices) for field in parsed)
    if total_choices > ENUM_MAX_CHOICES:
        raise ValueError("Expected at most four enum choices across the descriptor")
    for field in parsed:
        if field.kind not in range(1, 4 if version == VERSION_V1 else 7):
            raise ValueError("Unsupported field type for descriptor version")
        body += bytes([field.kind]) + _text(field.label, 12) + _field_format(field, parsed)
    if len(body) > (BODY_MAX_V1 if version == VERSION_V1 else BODY_MAX_V2):
        raise ValueError("Descriptor exceeds the short-APDU body budget; shorten labels or choices")
    return body


def sign_descriptor(body: bytes, key: ECC.EccKey) -> bytes:
    if not key.has_private() or key.curve != "NIST P-256":
        raise ValueError("Expected an issuer P-256 private key")
    if not body or body[0] not in (VERSION_V1, VERSION_V2):
        raise ValueError("Unsupported descriptor version")
    domain = DOMAIN if body[0] == VERSION_V1 else DOMAIN_V2
    return body + DSS.new(key, "deterministic-rfc6979", encoding="der").sign(SHA256.new(domain + body))


def make_test_descriptor(*, scalar: int = 1, **kwargs) -> bytes:
    """Use a publicly known INSECURE issuer; production credentials stay off-device."""
    return sign_descriptor(descriptor_body(**kwargs), ECC.construct(curve="P-256", d=scalar))


def encode_calldata(selector: bytes, fields: Sequence[FieldSpec],
                    values: Sequence[Union[bytes, int]]) -> bytes:
    if len(selector) != 4 or not 1 <= len(fields) <= 3 or len(fields) != len(values):
        raise ValueError("Expected a selector and one value per descriptor field")
    words = []
    for spec, value in zip(fields, values):
        field = _field(spec)
        kind = field.kind
        if kind == FieldKind.ADDRESS:
            if not isinstance(value, bytes) or len(value) != 64:
                raise ValueError("Expected a 64-byte QRL address")
            word = value
        else:
            maximum = 1 if kind == FieldKind.BOOL else 2**256 - 1
            if kind not in (FieldKind.UINT256, FieldKind.BOOL, FieldKind.TOKEN_AMOUNT,
                            FieldKind.DATETIME, FieldKind.ENUM) or not isinstance(value, int):
                raise ValueError("Expected an integer or boolean field")
            if not 0 <= value <= maximum:
                raise ValueError("Noncanonical numeric argument")
            if kind == FieldKind.DATETIME and DATETIME_MAX < value < maximum:
                raise ValueError("Expected 1970..9999 UTC or the uint256 maximum")
            if kind == FieldKind.ENUM and value not in dict(field.choices):
                raise ValueError("Unknown enum code")
            word = value.to_bytes(64, "big")
        words.append(word)
    return selector + b"".join(words)


def example_calldata(owner: bytes = b"\x11" * 64, limit: int = 100, enabled: bool = True) -> bytes:
    return encode_calldata(SELECTOR, FIELDS, (owner, limit, int(enabled)))
