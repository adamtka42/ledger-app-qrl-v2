"""Authenticated field formats: complete review and unchanged VM64 signatures."""
from copy import deepcopy
import pytest
from Crypto.Hash import SHA256
from Crypto.PublicKey import ECC
from Crypto.Signature import DSS
from dilithium_py.ml_dsa import ML_DSA_87
from ragger.bip import pack_derivation_path
from ragger.error import ExceptionRAPDU
from application_client.boilerplate_command_sender import BoilerplateCommandSender, CLA, InsType, Errors
from application_client.typed_data import PATH, permission_example, encode_typed_data, typed_data_hash, DOMAIN_TYPE
from application_client.typed_filters import Format, make_test_filter, filter_body
from application_client.token_metadata import make_test_metadata
from application_client.transaction_helpers import SIGNING_CONTEXT, get_public_key_chunks, get_signature_chunks


def example():
    doc = permission_example()
    doc["message"]["validUntil"] = 1800000000
    return doc


def records(doc):
    return [make_test_filter(doc, "spender", Format.RAW, "Authorized spender"),
            make_test_filter(doc, "limit", Format.AMOUNT, "Spending limit"),
            make_test_filter(doc, "validUntil", Format.DATETIME, "Valid until")]


def start(backend, doc):
    payload = encode_typed_data(doc)
    backend.exchange(cla=CLA, ins=InsType.SIGN_TYPED_DATA, p1=0, p2=0,
                     data=pack_derivation_path(PATH) + len(payload).to_bytes(4, "big"))
    return payload


def provide(backend, record, p1=0, p2=0):
    return backend.exchange(cla=CLA, ins=InsType.PROVIDE_TYPED_FILTER, p1=p1, p2=p2, data=record)


def assert_reset(backend):
    for ins, p2 in [(InsType.SIGN_TYPED_DATA, 1), (InsType.SIGN_TX, 1)]:
        with pytest.raises(ExceptionRAPDU) as exc:
            backend.exchange(cla=CLA, ins=ins, p1=2, p2=p2)
        assert exc.value.status == Errors.SW_BAD_STATE


@pytest.mark.parametrize("case", ["standard", "raw", "binary", "date_only", "token_field", "two_amounts", "all_fields", "maximum", "labels", "epoch", "last_date", "unlimited", "unlimited48", "reject"])
def test_typed_formats_review(backend, typed_filter_issuer, token_issuer, scenario_navigator, case):
    doc = example()
    meta = make_test_metadata(symbol="TKN", decimals=6)
    formats = records(doc)
    if case == "raw":
        meta = None
        formats = [make_test_filter(doc, "limit", Format.RAW, "Raw limit")]
    elif case == "binary":
        doc["types"][doc["primaryType"]].append({"name": "memo", "type": "string"})
        doc["message"]["memo"] = "A\0B"
        formats = records(doc) + [make_test_filter(doc, "memo", Format.RAW, "Order note")]
    elif case == "date_only":
        meta = None
        formats = [make_test_filter(doc, "validUntil", Format.DATETIME, "Valid until")]
    elif case == "token_field":
        doc["types"][doc["primaryType"]].append({"name": "asset", "type": "address"})
        doc["message"]["asset"] = "Q" + "33" * 64
        meta = make_test_metadata(contract=b"\x33" * 64)
        formats = [make_test_filter(doc, "limit", Format.AMOUNT, "Token amount", "asset")]
    elif case == "two_amounts":
        doc["types"][doc["primaryType"]].append({"name": "otherAmount", "type": "uint256"})
        doc["message"]["otherAmount"] = 7500000
        formats = records(doc) + [make_test_filter(doc, "otherAmount", Format.AMOUNT, "Other amount")]
    elif case == "all_fields":
        doc["types"][doc["primaryType"]].extend([{"name": "notes", "type": "string"}, {"name": "contacts", "type": "address[]"}])
        doc["message"]["notes"] = "_" + "W" * 60
        doc["message"]["contacts"] = ["Q" + "44" * 64, "Q" + "55" * 64]
        formats = records(doc)
    elif case == "maximum":
        doc["message"]["limit"] = 2**256 - 1
        formats = records(doc)
    elif case == "labels":
        formats = [make_test_filter(doc, "limit", Format.AMOUNT, "W" * 24)]
    elif case == "epoch":
        doc["message"]["validUntil"] = 0
        formats = records(doc)
    elif case in ("unlimited", "unlimited48"):
        bits = 48 if case == "unlimited48" else 256
        field = next(f for f in doc["types"][doc["primaryType"]] if f["name"] == "validUntil")
        field["type"] = f"uint{bits}"
        doc["message"]["validUntil"] = 2**bits - 1
        formats = records(doc)
    elif case == "last_date":
        doc["message"]["validUntil"] = 253402300799
        formats = records(doc)
    client = BoilerplateCommandSender(backend)
    client.get_public_key(PATH)
    pk = get_public_key_chunks(backend)
    if case == "reject":
        with pytest.raises(ExceptionRAPDU) as exc:
            with client.sign_typed_data(PATH, encode_typed_data(doc), token_metadata=meta, filters=formats):
                scenario_navigator.review_reject(test_name="test_typed_formats_reject")
        assert exc.value.status == Errors.SW_DENY
        assert_reset(backend)
        return
    with client.sign_typed_data(PATH, encode_typed_data(doc), token_metadata=meta, filters=formats):
        scenario_navigator.review_approve(test_name=f"test_typed_formats_{case}")
    sig = get_signature_chunks(backend, client.get_async_response().data, ins=InsType.SIGN_TYPED_DATA)
    assert ML_DSA_87.verify(pk, typed_data_hash(doc), sig, ctx=SIGNING_CONTEXT)
    changed = deepcopy(doc)
    changed["message"]["nonce"] = 2
    assert not ML_DSA_87.verify(pk, typed_data_hash(changed), sig, ctx=SIGNING_CONTEXT)


@pytest.mark.parametrize("change", ["name", "version", "chain", "high_chain", "contract", "field_name", "field_type", "unused_type", "order"])
def test_typed_formats_binding(backend, typed_filter_issuer, token_issuer, change):
    doc = example()
    formats = records(doc)
    if change == "name": doc["domain"]["name"] = "Different DEX"
    elif change == "version": doc["domain"]["version"] = "2"
    elif change == "chain": doc["domain"]["chainId"] = 2
    elif change == "high_chain": doc["domain"]["chainId"] = 2**128 + 1
    elif change == "contract": doc["domain"]["verifyingContract"] = "Q" + "44" * 64
    elif change == "field_name":
        doc["types"][doc["primaryType"]][1]["name"] = "quota"
        doc["message"]["quota"] = doc["message"].pop("limit")
    elif change == "field_type": doc["types"][doc["primaryType"]][1]["type"] = "uint512"
    elif change == "unused_type": doc["types"]["Extra"] = [{"name": "value", "type": "uint256"}]
    else: doc["types"][doc["primaryType"]].reverse()
    with pytest.raises(ExceptionRAPDU) as exc:
        with BoilerplateCommandSender(backend).sign_typed_data(PATH, encode_typed_data(doc),
                token_metadata=make_test_metadata(), filters=formats):
            pass
    assert exc.value.status == Errors.SW_TYPED_FILTER_MISMATCH
    assert_reset(backend)


@pytest.mark.parametrize("change", ["no_metadata", "token", "network", "high_network", "unknown", "address_amount", "array", "wide_amount", "late_date", "near_maximum"])
def test_typed_formats_invalid_semantics(backend, typed_filter_issuer, token_issuer, change):
    doc = example()
    meta = make_test_metadata()
    if change == "no_metadata": meta = None
    elif change == "token": meta = make_test_metadata(contract=b"\x33" * 64)
    elif change == "network": meta = make_test_metadata(chain_id=2)
    elif change == "high_network": meta = make_test_metadata(chain_id=2**128 + 1)
    elif change == "wide_amount": doc["types"][doc["primaryType"]][1]["type"] = "uint512"
    elif change == "late_date": doc["message"]["validUntil"] = 253402300800
    elif change == "near_maximum": doc["message"]["validUntil"] = 2**256 - 2
    formats = records(doc)
    if change == "unknown": formats = [make_test_filter(doc, "missing", Format.RAW, "Missing")]; meta = None
    elif change == "address_amount": formats = [make_test_filter(doc, "spender", Format.AMOUNT, "Amount")]
    elif change == "array":
        doc["types"][doc["primaryType"]].append({"name": "items", "type": "uint256[]"})
        doc["message"]["items"] = [1]
        formats = [make_test_filter(doc, "items", Format.RAW, "Items")]; meta = None
    with pytest.raises(ExceptionRAPDU) as exc:
        with BoilerplateCommandSender(backend).sign_typed_data(PATH, encode_typed_data(doc), token_metadata=meta, filters=formats):
            pass
    assert exc.value.status == Errors.SW_TYPED_FILTER_MISMATCH
    assert_reset(backend)


@pytest.mark.parametrize("kind", [Format.AMOUNT, Format.DATETIME])
@pytest.mark.parametrize("type_name,value", [
    ("int256", 1),
    ("bool", False),
    ("string", "1"),
    ("bytes32", bytes(32)),
    ("address", (1).to_bytes(64, "big")),
], ids=["int", "bool", "string", "bytes32", "low_address"])
def test_numeric_filter_requires_uint(backend, typed_filter_issuer, token_issuer, kind, type_name, value):
    doc = example()
    doc["types"][doc["primaryType"]][1]["type"] = type_name
    doc["message"]["limit"] = value
    record = make_test_filter(doc, "limit", kind, "Limit")
    meta = make_test_metadata() if kind == Format.AMOUNT else None
    with pytest.raises(ExceptionRAPDU) as exc:
        with BoilerplateCommandSender(backend).sign_typed_data(
                PATH, encode_typed_data(doc), token_metadata=meta, filters=[record]):
            pass
    assert exc.value.status == Errors.SW_TYPED_FILTER_MISMATCH
    assert_reset(backend)


@pytest.mark.parametrize("change", ["signature", "label", "wrong_domain", "duplicate", "mixed_binding", "too_many", "p1", "p2", "late"])
def test_typed_formats_records(backend, typed_filter_issuer, change):
    doc = example()
    payload = start(backend, doc)
    record = make_test_filter(doc, "spender", Format.RAW, "Spender")
    expected = Errors.SW_TYPED_FILTER_UNTRUSTED
    if change == "signature": record = make_test_filter(doc, "spender", Format.RAW, "Spender", scalar=2)
    elif change == "label":
        body = filter_body(doc, "spender", Format.RAW, "Spender")
        record = record[:len(body)-1] + b"X" + record[len(body):]
    elif change == "wrong_domain":
        body = filter_body(doc, "spender", Format.RAW, "Spender")
        key = ECC.construct(curve="P-256", d=1)
        record = body + DSS.new(key, "deterministic-rfc6979", encoding="der").sign(SHA256.new(b"QRL-TOKEN-METADATA-V1" + body))
    elif change == "duplicate":
        provide(backend, record); expected = Errors.SW_TYPED_FILTER_INVALID
    elif change == "mixed_binding":
        provide(backend, record)
        doc["domain"]["name"] = "Other"
        record = make_test_filter(doc, "nonce", Format.RAW, "Nonce")
        expected = Errors.SW_TYPED_FILTER_INVALID
    elif change == "too_many":
        for name in ("spender", "limit", "nonce", "validUntil"):
            provide(backend, make_test_filter(doc, name, Format.RAW, "Label"))
        record = make_test_filter(doc, "extra", Format.RAW, "Extra")
        expected = Errors.SW_TYPED_FILTER_INVALID
    elif change in ("p1", "p2"): expected = Errors.SW_WRONG_P1P2
    elif change == "late":
        backend.exchange(cla=CLA, ins=InsType.SIGN_TYPED_DATA, p1=1, p2=0, data=payload[:1])
        expected = Errors.SW_BAD_STATE
    with pytest.raises(ExceptionRAPDU) as exc:
        provide(backend, record, p1=1 if change == "p1" else 0, p2=1 if change == "p2" else 0)
    assert exc.value.status == expected
    assert_reset(backend)


def test_typed_formats_no_session(backend):
    with pytest.raises(ExceptionRAPDU) as exc:
        provide(backend, make_test_filter(example(), "spender", Format.RAW, "Spender"))
    assert exc.value.status == Errors.SW_BAD_STATE
