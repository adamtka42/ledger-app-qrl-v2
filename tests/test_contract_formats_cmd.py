"""V2 argument semantics, metadata binding and backwards-compatible clear review."""
import pytest
from Crypto.Hash import SHA256, keccak
from Crypto.PublicKey import ECC
from Crypto.Signature import DSS
from dilithium_py.ml_dsa import ML_DSA_87
from ragger.error import ExceptionRAPDU
from application_client.boilerplate_command_sender import BoilerplateCommandSender, CLA, InsType, Errors
from application_client.contract_calls import (Field, FieldKind, TEST_CONTRACT,
    SELECTOR, DATETIME_MAX, DOMAIN, descriptor_body, make_test_descriptor, encode_calldata)
from application_client.token_calls import PATH, preimage, start, enable_nonce_and_hash
from application_client.token_metadata import make_test_metadata, transfer_calldata
from application_client.transaction_helpers import SIGNING_CONTEXT, get_public_key_chunks, get_signature_chunks

FIELDS = (Field(FieldKind.TOKEN_AMOUNT, "Amount"), Field(FieldKind.DATETIME, "Deadline"),
          Field(FieldKind.ENUM, "Mode", choices=((0, "Open"), (1, "Done"), (2, "Hold"))))


def descriptor(fields=FIELDS, **kwargs):
    return make_test_descriptor(version=2, operation="Set order", fields=fields, **kwargs)


def transaction(fields=FIELDS, values=(12500000, 1800000000, 2)):
    return preimage(encode_calldata(SELECTOR, fields, values), contract=TEST_CONTRACT)


def metadata(**kwargs):
    return make_test_metadata(contract=TEST_CONTRACT, **kwargs)


def assert_reset(backend):
    for p2 in (0, 1, 17):
        with pytest.raises(ExceptionRAPDU) as exc:
            backend.exchange(cla=CLA, ins=InsType.SIGN_TX, p1=2, p2=p2)
        assert exc.value.status == Errors.SW_BAD_STATE


@pytest.mark.parametrize("case", ["standard", "zero", "maximum", "epoch", "leap", "last_date", "unlimited", "reject", "token_arg", "two_enums", "two_amounts", "transfer_descriptor"])
def test_contract_formats_review(backend, contract_issuer, token_issuer, device, navigator, scenario_navigator, case):
    fields, values = FIELDS, (12500000, 1800000000, 2)
    token_contract = TEST_CONTRACT
    selector = SELECTOR
    if case == "zero": values = (0, 1800000000, 0)
    elif case == "maximum":
        values = (2**256 - 1, 1800000000, 2)
        enable_nonce_and_hash(backend, device, navigator)
    elif case == "epoch": values = (12500000, 0, 1)
    elif case == "leap": values = (12500000, 951782400, 2)
    elif case == "last_date": values = (12500000, DATETIME_MAX, 2)
    elif case == "unlimited": values = (12500000, 2**256 - 1, 2)
    elif case == "token_arg":
        fields = (Field(FieldKind.TOKEN_AMOUNT, "Amount", token_index=1),
                  Field(FieldKind.ADDRESS, "Token"), FIELDS[2])
        token_contract = b"\x22" * 64
        values = (12500000, token_contract, 2)
    elif case == "two_enums":
        fields = (Field(FieldKind.ENUM, "First", choices=((7, "Open"), (9, "Done"))),
                  Field(FieldKind.ENUM, "Second", choices=((1, "Open"), (7, "Hold"))), FIELDS[0])
        values = (9, 7, 12500000)
    elif case == "two_amounts":
        fields = (Field(FieldKind.ADDRESS, "Token"),
                  Field(FieldKind.TOKEN_AMOUNT, "Sell", token_index=0),
                  Field(FieldKind.TOKEN_AMOUNT, "Buy"))
        values = (TEST_CONTRACT, 12500000, 7500000)
    elif case == "transfer_descriptor":
        # Both decoders accept this calldata; the signed descriptor must own the review.
        selector = transfer_calldata(0)[:4]
        fields = (Field(FieldKind.ADDRESS, "Receiver"), Field(FieldKind.TOKEN_AMOUNT, "Quantity"))
        values = (b"\x11" * 64, 12500000)
    client = BoilerplateCommandSender(backend)
    client.get_public_key(PATH)
    pk = get_public_key_chunks(backend)
    tx = preimage(encode_calldata(selector, fields, values), contract=TEST_CONTRACT)
    meta = make_test_metadata(contract=token_contract, symbol="TKN", decimals=6)
    signed_descriptor = descriptor(fields, selector=selector)
    if case == "reject":
        with pytest.raises(ExceptionRAPDU) as exc:
            with client.sign_tx(PATH, tx, token_metadata=meta, contract_descriptor=signed_descriptor):
                scenario_navigator.review_reject(test_name="test_contract_formats_reject")
        assert exc.value.status == Errors.SW_DENY
        assert_reset(backend)
        return
    with client.sign_tx(PATH, tx, token_metadata=meta, contract_descriptor=signed_descriptor):
        scenario_navigator.review_approve(test_name=f"test_contract_formats_{case}",
            custom_screen_text="Sign contract call" if device.is_nano else None)
    sig = get_signature_chunks(backend, client.get_async_response().data)
    assert ML_DSA_87.verify(pk, keccak.new(digest_bits=256, data=tx).digest(), sig, ctx=SIGNING_CONTEXT)
    changed = bytearray(tx); changed[-1] ^= 1
    assert not ML_DSA_87.verify(pk, keccak.new(digest_bits=256, data=changed).digest(), sig, ctx=SIGNING_CONTEXT)


@pytest.mark.parametrize("order", ["metadata_first", "descriptor_first"])
def test_contract_formats_metadata_order(backend, contract_issuer, token_issuer, scenario_navigator, device, order):
    start(backend)
    records = [(InsType.PROVIDE_TOKEN_METADATA, metadata()), (InsType.PROVIDE_CONTRACT_DESCRIPTOR, descriptor())]
    if order == "descriptor_first": records.reverse()
    for ins, data in records:
        backend.exchange(cla=CLA, ins=ins, p1=0, p2=0, data=data)
    tx = transaction()
    chunks = [tx[i:i+255] for i in range(0, len(tx), 255)]
    for chunk in chunks[:-1]:
        backend.exchange(cla=CLA, ins=InsType.SIGN_TX, p1=1, p2=0, data=chunk)
    with backend.exchange_async(cla=CLA, ins=InsType.SIGN_TX, p1=2, p2=0, data=chunks[-1]):
        scenario_navigator.review_approve(do_comparison=False,
            custom_screen_text="Sign contract call" if device.is_nano else None)


@pytest.mark.parametrize("change", ["missing_metadata", "token", "network", "high_network",
                                     "amount_padding", "date_overflow", "date_near_max", "date_padding", "enum_unknown", "enum_padding"])
def test_contract_formats_mismatch(backend, contract_issuer, token_issuer, change):
    meta = metadata()
    if change == "token": meta = make_test_metadata(contract=b"\x55" * 64)
    elif change == "network": meta = metadata(chain_id=2)
    elif change == "high_network": meta = metadata(chain_id=2**128 + 1)
    elif change == "missing_metadata": meta = None
    data = bytearray(encode_calldata(SELECTOR, FIELDS, (12500000, 1800000000, 2)))
    if change == "amount_padding": data[4] = 1
    elif change == "date_overflow": data[68:132] = (DATETIME_MAX + 1).to_bytes(64, "big")
    elif change == "date_near_max": data[68:132] = (2**256 - 2).to_bytes(64, "big")
    elif change == "date_padding": data[68] = 1
    elif change == "enum_unknown": data[195] = 3
    elif change == "enum_padding": data[194] = 1
    tx = preimage(bytes(data), contract=TEST_CONTRACT)
    with pytest.raises(ExceptionRAPDU) as exc:
        with BoilerplateCommandSender(backend).sign_tx(PATH, tx, token_metadata=meta, contract_descriptor=descriptor()):
            pass
    assert exc.value.status == Errors.SW_CONTRACT_CALL_MISMATCH
    assert_reset(backend)


@pytest.mark.parametrize("change", ["version", "reference", "enum_code", "enum_caption", "kind"])
def test_contract_formats_attestation_binding(backend, contract_issuer, change):
    start(backend)
    fields = (Field(FieldKind.TOKEN_AMOUNT, "Amount"), Field(FieldKind.ADDRESS, "Token"), FIELDS[2])
    body = descriptor_body(version=2, operation="Set", fields=fields)
    # Keep fields structurally valid but do not update the signature.
    data = bytearray(make_test_descriptor(version=2, operation="Set", fields=fields))
    if change == "reference": data[114] = 1
    elif change == "enum_code": data[141] = 4
    elif change == "enum_caption": data[131] = ord("S")
    elif change == "kind": data[115] = FieldKind.DATETIME
    else:
        # The same V2 body signed under V1's domain must be refused.
        sig = DSS.new(ECC.construct(curve="P-256", d=1), "deterministic-rfc6979",
                      encoding="der").sign(SHA256.new(DOMAIN + body))
        data = bytearray(body + sig)
    with pytest.raises(ExceptionRAPDU) as exc:
        backend.exchange(cla=CLA, ins=InsType.PROVIDE_CONTRACT_DESCRIPTOR, p1=0, p2=0, data=bytes(data))
    assert exc.value.status == Errors.SW_CONTRACT_DESCRIPTOR_UNTRUSTED
    assert_reset(backend)


def test_contract_formats_without_token_metadata(backend, contract_issuer, scenario_navigator, device):
    fields = (Field(FieldKind.DATETIME, "When"), Field(FieldKind.ENUM, "Mode", choices=((7, "Market"), (9, "Limit"))))
    tx = transaction(fields, (1800000000, 9))
    with BoilerplateCommandSender(backend).sign_tx(PATH, tx, contract_descriptor=descriptor(fields)):
        scenario_navigator.review_approve(test_name="test_contract_formats_no_token",
            custom_screen_text="Sign contract call" if device.is_nano else None)


@pytest.mark.parametrize("metadata_token", [TEST_CONTRACT, b"\x22" * 64])
def test_contract_formats_each_amount_binding(backend, contract_issuer, token_issuer, metadata_token):
    fields = (Field(FieldKind.ADDRESS, "Token"),
              Field(FieldKind.TOKEN_AMOUNT, "Sell", token_index=0),
              Field(FieldKind.TOKEN_AMOUNT, "Buy"))
    values = (b"\x22" * 64, 12500000, 7500000)
    tx = transaction(fields, values)
    with pytest.raises(ExceptionRAPDU) as exc:
        with BoilerplateCommandSender(backend).sign_tx(PATH, tx,
                token_metadata=make_test_metadata(contract=metadata_token),
                contract_descriptor=descriptor(fields)):
            pass
    assert exc.value.status == Errors.SW_CONTRACT_CALL_MISMATCH
    assert_reset(backend)
