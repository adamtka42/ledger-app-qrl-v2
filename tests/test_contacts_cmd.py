"""User-approved, seed-bound contacts; no ENS or issuer service is required."""
import hashlib
import hmac
from itertools import product
import pytest
from bip_utils import Bip39SeedGenerator, Bip32Secp256k1
from Crypto.Hash import keccak
from dilithium_py.ml_dsa import ML_DSA_87
from ragger.error import ExceptionRAPDU
from application_client.boilerplate_command_sender import BoilerplateCommandSender, CLA, InsType, Errors
from application_client.contacts import contact_body, ContactReceipt, DOMAIN
from application_client.token_calls import PATH, preimage, start, enable_nonce_and_hash, enable_blind_signing
from application_client.token_metadata import make_test_metadata, transfer_calldata, approval_calldata, transfer_from_calldata
from application_client.transaction import build_transaction_preimage
from application_client.transaction_helpers import SIGNING_CONTEXT, get_public_key_chunks, get_signature_chunks

ADDRESS = bytes.fromhex("11" * 64)
NAME = "Alice"


def register(backend, device, scenario_navigator, *, chain=1, address=ADDRESS, name=NAME,
             test_name=None):
    client = BoilerplateCommandSender(backend)
    body = contact_body(chain, address, name)
    with client.register_contact(body):
        scenario_navigator.address_review_approve(
            test_name=test_name,
            custom_screen_text=r"^Trust contact" if device.is_nano else None,
            do_comparison=test_name is not None,
        )
    proof = client.get_async_response().data
    assert len(proof) == 32
    return ContactReceipt(body, proof).payload()


def assert_revoked(backend):
    for p2 in (0, 1):
        with pytest.raises(ExceptionRAPDU) as exc:
            backend.exchange(cla=CLA, ins=InsType.SIGN_TX, p1=2, p2=p2,
                             data=b"\x02" if p2 == 0 else b"")
        assert exc.value.status == Errors.SW_BAD_STATE


def provide(backend, payload, *, p1=0, p2=0):
    return backend.exchange(cla=CLA, ins=InsType.PROVIDE_CONTACT, p1=p1, p2=p2, data=payload)


def native_tx(**changes):
    options = dict(chain_id=1, nonce=3, gas_tip_cap=0, gas_fee_cap=2_550_000_000,
                   gas=25000, to=ADDRESS, value=10**18)
    options.update(changes)
    return build_transaction_preimage(**options)


@pytest.mark.parametrize("maximum", [False, True], ids=["ordinary", "maximum"])
def test_register_contact(backend, device, scenario_navigator, request, maximum):
    chain, name = (2**256 - 1, "ABCDEFGHIJKLMNOPQRSTUVWX") if maximum else (1, NAME)
    receipt = register(backend, device, scenario_navigator, chain=chain, name=name,
                       test_name=f"test_contact_register_{'maximum' if maximum else 'ordinary'}")
    # Seed-specific known answer, for the public default Speculos test mnemonic only.
    # Hardware and deliberately customized simulator seeds still run all receipt tests.
    if request.config.getoption("backend") == "speculos":
        from ragger.bip.seed import SPECULOS_MNEMONIC
        from ragger.conftest import configuration
        if not configuration.OPTIONAL.CUSTOM_SEED and not request.config.getoption("seed"):
            seed = Bip39SeedGenerator(SPECULOS_MNEMONIC).Generate()
            key = Bip32Secp256k1.FromSeed(seed).DerivePath("m/44'/238'/0'/0'/0'").PrivateKey().Raw().ToBytes()
            expected = hmac.new(key, DOMAIN + receipt[:-32], hashlib.sha256).digest()
            assert receipt[-32:] == expected
            other_seed = Bip39SeedGenerator("abandon " * 23 + "art").Generate()
            other_key = Bip32Secp256k1.FromSeed(other_seed).DerivePath("m/44'/238'/0'/0'/0'").PrivateKey().Raw().ToBytes()
            foreign_proof = hmac.new(other_key, DOMAIN + receipt[:-32], hashlib.sha256).digest()
            assert foreign_proof != expected
            start(backend)
            with pytest.raises(ExceptionRAPDU) as exc:
                provide(backend, receipt[:-32] + foreign_proof)
            assert exc.value.status == Errors.SW_CONTACT_UNTRUSTED

    assert_revoked(backend)
    start(backend)
    provide(backend, receipt)
    # The proof is reusable, but its presence in a transaction is session-local.
    start(backend)
    provide(backend, receipt)


def test_contact_registration_rejected(backend, device, scenario_navigator):
    client = BoilerplateCommandSender(backend)
    with pytest.raises(ExceptionRAPDU) as exc:
        with client.register_contact(contact_body(1, ADDRESS, NAME)):
            scenario_navigator.review_reject(
                test_name="test_contact_register_reject",
                custom_screen_text=r"^Cancel$" if device.is_nano else r"^Confirm$",
            )
    assert exc.value.status == Errors.SW_DENY
    assert_revoked(backend)


@pytest.mark.parametrize("operation", ["native", "transfer", "approve", "transferFrom", "maximum_name"])
def test_transaction_with_contact(backend, request, device, navigator, scenario_navigator, operation):
    actual_operation = "native" if operation == "maximum_name" else operation
    if actual_operation != "native":
        request.getfixturevalue("token_issuer")
    receipt = register(backend, device, scenario_navigator,
                       name="W" * 24 if operation == "maximum_name" else NAME)
    enable_nonce_and_hash(backend, device, navigator)
    client = BoilerplateCommandSender(backend)
    client.get_public_key(PATH)
    public_key = get_public_key_chunks(backend)
    metadata = {}
    if actual_operation == "native":
        tx = native_tx()
    else:
        calldata = {"transfer": transfer_calldata(10_000_000, ADDRESS),
                    "approve": approval_calldata(10_000_000, ADDRESS),
                    "transferFrom": transfer_from_calldata(10_000_000, bytes.fromhex("33" * 64), ADDRESS)}[actual_operation]
        tx = preimage(calldata)
        metadata["token_metadata"] = make_test_metadata()
    with client.sign_tx(PATH, tx, contact=receipt, **metadata):
        scenario_navigator.review_approve(test_name=f"test_contact_transaction_{operation}",
                                          custom_screen_text=r"^Approve token" if
                                          device.is_nano and operation == "approve" else None)
    signature = get_signature_chunks(backend, client.get_async_response().data)
    digest = keccak.new(digest_bits=256, data=tx).digest()
    assert ML_DSA_87.verify(public_key, digest, signature, ctx=SIGNING_CONTEXT)
    altered = bytearray(tx); altered[-1] ^= 1
    assert not ML_DSA_87.verify(public_key, keccak.new(digest_bits=256, data=bytes(altered)).digest(),
                                signature, ctx=SIGNING_CONTEXT)
    assert_revoked(backend)


@pytest.mark.parametrize("mutation", ["chain", "high_chain", "address", "name", "proof_first", "proof_last"])
def test_contact_proof_tampering(backend, device, scenario_navigator, mutation):
    receipt = bytearray(register(backend, device, scenario_navigator))
    index = {"chain": 32, "high_chain": 1, "address": 96, "name": 100,
             "proof_first": len(receipt) - 32, "proof_last": len(receipt) - 1}[mutation]
    receipt[index] ^= 2 if mutation == "chain" else 1  # Keep the changed body canonical.
    start(backend)
    with pytest.raises(ExceptionRAPDU) as exc:
        provide(backend, bytes(receipt))
    assert exc.value.status == Errors.SW_CONTACT_UNTRUSTED
    assert_revoked(backend)


@pytest.mark.parametrize("mutation", ["chain", "high_chain", "address", "creation"])
def test_contact_transaction_mismatch(backend, device, scenario_navigator, mutation):
    receipt = register(backend, device, scenario_navigator)
    options = {"chain": {"chain_id": 2}, "high_chain": {"chain_id": 2**128 + 1},
               "address": {"to": bytes.fromhex("22" * 64)}, "creation": {"to": b""}}[mutation]
    with pytest.raises(ExceptionRAPDU) as exc:
        with BoilerplateCommandSender(backend).sign_tx(PATH, native_tx(**options), contact=receipt):
            pass
    assert exc.value.status == Errors.SW_CONTACT_MISMATCH
    assert_revoked(backend)


@pytest.mark.parametrize("case", ["before_session", "duplicate", "after_data", "after_complete"])
def test_contact_session_order(backend, device, scenario_navigator, case):
    receipt = register(backend, device, scenario_navigator)
    if case != "before_session":
        start(backend)
    if case == "duplicate":
        provide(backend, receipt)
    elif case == "after_data":
        backend.exchange(cla=CLA, ins=InsType.SIGN_TX, p1=1, p2=0, data=native_tx()[:1])
    elif case == "after_complete":
        with BoilerplateCommandSender(backend).sign_tx(PATH, native_tx(), contact=receipt):
            scenario_navigator.review_approve(do_comparison=False)
        # Stop an approved but unfinished signature export by sending an out-of-order receipt.
    with pytest.raises(ExceptionRAPDU) as exc:
        provide(backend, receipt)
    assert exc.value.status == Errors.SW_BAD_STATE
    assert_revoked(backend)


@pytest.mark.parametrize("command", [InsType.REGISTER_CONTACT, InsType.PROVIDE_CONTACT])
@pytest.mark.parametrize("case", ["empty", "truncated", "trailing", "version", "zero_chain", "name_length", "newline", "unicode"])
def test_invalid_contact_body(backend, command, case):
    body = bytearray(contact_body(1, ADDRESS, NAME))
    if case == "empty": body = bytearray()
    elif case == "truncated": body = body[:-1]
    elif case == "trailing": body += b"\0"
    elif case == "version": body[0] = 2
    elif case == "zero_chain": body[1:33] = bytes(32)
    elif case == "name_length": body[97] = 25
    elif case == "newline": body[100] = 10
    elif case == "unicode": body[100] = 0xc3
    if command == InsType.PROVIDE_CONTACT:
        start(backend)
        body += bytes(32)
    with pytest.raises(ExceptionRAPDU) as exc:
        backend.exchange(cla=CLA, ins=command, p1=0, p2=0, data=bytes(body))
    assert exc.value.status == Errors.SW_CONTACT_INVALID
    assert_revoked(backend)


@pytest.mark.parametrize("command", [InsType.REGISTER_CONTACT, InsType.PROVIDE_CONTACT])
@pytest.mark.parametrize("p1,p2", [(1, 0), (0, 1)])
def test_contact_wrong_p1p2(backend, command, p1, p2):
    start(backend)
    with pytest.raises(ExceptionRAPDU) as exc:
        backend.exchange(cla=CLA, ins=command, p1=p1, p2=p2, data=b"")
    assert exc.value.status == Errors.SW_WRONG_P1P2
    assert_revoked(backend)


def test_contact_must_match_token_recipient(backend, token_issuer, device, scenario_navigator):
    # A valid alias for the outer contract must not label the decoded token recipient.
    receipt = register(backend, device, scenario_navigator, address=bytes.fromhex("22" * 64))
    with pytest.raises(ExceptionRAPDU) as exc:
        with BoilerplateCommandSender(backend).sign_tx(
                PATH, preimage(transfer_calldata(10_000_000, ADDRESS)),
                token_metadata=make_test_metadata(), contact=receipt):
            pass
    assert exc.value.status == Errors.SW_CONTACT_MISMATCH
    assert_revoked(backend)


def test_contact_does_not_clear_sign_unknown_calldata(backend, device, scenario_navigator):
    receipt = register(backend, device, scenario_navigator)
    with pytest.raises(ExceptionRAPDU) as exc:
        with BoilerplateCommandSender(backend).sign_tx(
                PATH, native_tx(data=b"\xde\xad\xbe\xef"), contact=receipt):
            pass
    assert exc.value.status == Errors.SW_DENY
    assert_revoked(backend)


@pytest.mark.parametrize("contact_first", [False, True])
def test_contact_and_token_metadata_order(backend, token_issuer, device, scenario_navigator, contact_first):
    receipt = register(backend, device, scenario_navigator)
    start(backend)
    records = [(InsType.PROVIDE_CONTACT, receipt),
               (InsType.PROVIDE_TOKEN_METADATA, make_test_metadata())]
    if not contact_first:
        records.reverse()
    for command, payload in records:
        backend.exchange(cla=CLA, ins=command, p1=0, p2=0, data=payload)
    # Both annotations must survive: token metadata resolves the inner recipient,
    # and the contact must still reject a different one, in either APDU order.
    tx = preimage(transfer_calldata(10_000_000, bytes.fromhex("44" * 64)))
    assert len(tx) <= 255
    with pytest.raises(ExceptionRAPDU) as exc:
        backend.exchange(cla=CLA, ins=InsType.SIGN_TX, p1=2, p2=0, data=tx)
    assert exc.value.status == Errors.SW_CONTACT_MISMATCH
    assert_revoked(backend)


def test_contact_with_blind_signing(backend, device, navigator, scenario_navigator):
    receipt = register(backend, device, scenario_navigator)
    enable_blind_signing(device, navigator)
    client = BoilerplateCommandSender(backend)
    client.get_public_key(PATH)
    public_key = get_public_key_chunks(backend)
    tx = native_tx(data=b"\xde\xad\xbe\xef")
    with client.sign_tx(PATH, tx, contact=receipt):
        scenario_navigator.review_approve_with_warning(test_name="test_contact_blind_signing")
    signature = get_signature_chunks(backend, client.get_async_response().data)
    assert ML_DSA_87.verify(public_key, keccak.new(digest_bits=256, data=tx).digest(),
                            signature, ctx=SIGNING_CONTEXT)
    assert_revoked(backend)


@pytest.mark.parametrize("command", [InsType.REGISTER_CONTACT, InsType.PROVIDE_CONTACT])
@pytest.mark.parametrize("name", ["binance." + "".join(c) for c in product("qQ", "rR", "lL")] +
                         ["sub.alice.qrl"])
def test_personal_contact_rejects_qns_suffix(backend, command, name):
    # Use the shared wire encoder directly to exercise firmware policy rather
    # than a host-side check. The same encoder remains usable for QNS names.
    body = contact_body(1, ADDRESS, name)
    if command == InsType.PROVIDE_CONTACT:
        start(backend)
        body += bytes(32)
    with pytest.raises(ExceptionRAPDU) as exc:
        backend.exchange(cla=CLA, ins=command, p1=0, p2=0, data=body)
    assert exc.value.status == Errors.SW_CONTACT_INVALID
    assert_revoked(backend)


def test_qns_suffix_rejects_valid_legacy_contact_receipt(backend, request):
    # Independently recreate a receipt valid under the old policy. No real
    # wallet secret is used: this known seed is public Speculos test material.
    if request.config.getoption("backend") != "speculos":
        pytest.skip("Legacy receipt vector requires the default public Speculos seed")
    from ragger.bip.seed import SPECULOS_MNEMONIC
    from ragger.conftest import configuration
    if configuration.OPTIONAL.CUSTOM_SEED or request.config.getoption("seed"):
        pytest.skip("Legacy receipt vector requires the default public Speculos seed")
    body = contact_body(1, ADDRESS, "binance.qrl")
    seed = Bip39SeedGenerator(SPECULOS_MNEMONIC).Generate()
    key = Bip32Secp256k1.FromSeed(seed).DerivePath("m/44'/238'/0'/0'/0'").PrivateKey().Raw().ToBytes()
    proof = hmac.new(key, DOMAIN + body, hashlib.sha256).digest()
    start(backend)
    with pytest.raises(ExceptionRAPDU) as exc:
        provide(backend, body + proof)
    assert exc.value.status == Errors.SW_CONTACT_INVALID
    assert_revoked(backend)


@pytest.mark.parametrize("name", ["QRL", "binance.qrl.wallet", "binance.qrlx"])
def test_personal_contact_accepts_nonreserved_names(backend, device, scenario_navigator, name):
    receipt = register(backend, device, scenario_navigator, name=name)
    start(backend)
    provide(backend, receipt)
