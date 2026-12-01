"""Authenticate QNS names before review; names never alter the signed transaction."""
import pytest
from ragger.error import ExceptionRAPDU
from Crypto.Hash import keccak
from dilithium_py.ml_dsa import ML_DSA_87
from application_client.boilerplate_command_sender import BoilerplateCommandSender, CLA, InsType, Errors
from application_client.contacts import contact_body
from application_client.trusted_names import make_test_name
from application_client.token_calls import PATH, preimage, start, enable_nonce_and_hash, enable_blind_signing
from application_client.token_metadata import make_test_metadata, transfer_calldata, approval_calldata, transfer_from_calldata
from application_client.transaction import build_transaction_preimage
from application_client.transaction_helpers import SIGNING_CONTEXT, get_public_key_chunks, get_signature_chunks

ADDRESS = b"\x11" * 64


def native_tx(chain=1, data=b""):
    return build_transaction_preimage(chain_id=chain, nonce=3, gas_tip_cap=0,
                                      gas_fee_cap=2_550_000_000, gas=100_000,
                                      to=ADDRESS, value=10**18, data=data)


def assert_reset(backend):
    for p2 in (0, 1, 17):
        with pytest.raises(ExceptionRAPDU) as exc:
            backend.exchange(cla=CLA, ins=InsType.SIGN_TX, p1=2, p2=p2)
        assert exc.value.status == Errors.SW_BAD_STATE


def test_qns_issuer_configuration(backend, request):
    start(backend)
    client = BoilerplateCommandSender(backend)
    try:
        challenge = client.get_name_challenge()
    except ExceptionRAPDU as exc:
        assert exc.status == Errors.SW_TRUSTED_NAME_NO_ISSUER
        assert not request.config.getoption("--qns-name-test-key"), "QNS test issuer required"
        assert_reset(backend)
    else:
        assert len(challenge) == 32
        client.provide_trusted_name(make_test_name(challenge))


@pytest.mark.parametrize("operation", ["native", "transfer", "approve", "transferFrom", "maximum"])
def test_qns_name_review(backend, request, device, navigator, scenario_navigator, qns_issuer, operation):
    if operation in ("transfer", "approve", "transferFrom"):
        request.getfixturevalue("token_issuer")
    client = BoilerplateCommandSender(backend)
    enable_nonce_and_hash(backend, device, navigator)
    client.get_public_key(PATH)
    pk = get_public_key_chunks(backend)
    chain = 2**256 - 1 if operation == "maximum" else 1
    name = "wwwwwwwwwwwwwwwwwwww.qrl" if operation == "maximum" else "alice.qrl"
    tx, metadata = native_tx(chain), {}
    if operation in ("transfer", "approve", "transferFrom"):
        data = {"transfer": transfer_calldata(10_000_000, ADDRESS),
                "approve": approval_calldata(10_000_000, ADDRESS),
                "transferFrom": transfer_from_calldata(10_000_000, b"\x33" * 64, ADDRESS)}[operation]
        tx, metadata = preimage(data), {"token_metadata": make_test_metadata()}
    with client.sign_tx(PATH, tx, trusted_name=lambda c: make_test_name(c, chain, ADDRESS, name), **metadata):
        scenario_navigator.review_approve(test_name=f"test_qns_name_{operation}",
                                          custom_screen_text=r"^Approve token" if
                                          device.is_nano and operation == "approve" else None)
    signature = get_signature_chunks(backend, client.get_async_response().data)
    assert ML_DSA_87.verify(pk, keccak.new(digest_bits=256, data=tx).digest(), signature, ctx=SIGNING_CONTEXT)
    altered = bytearray(tx); altered[-1] ^= 1
    assert not ML_DSA_87.verify(pk, keccak.new(digest_bits=256, data=altered).digest(), signature,
                               ctx=SIGNING_CONTEXT)


@pytest.mark.parametrize("field", ["version", "network", "address", "name", "challenge", "signature",
                                  "der", "trailing", "wrong_key", "suffix", "uppercase"])
def test_qns_rejects_tampering(backend, qns_issuer, field):
    start(backend)
    client = BoilerplateCommandSender(backend)
    challenge = client.get_name_challenge()
    data = bytearray(make_test_name(challenge))
    expected = Errors.SW_TRUSTED_NAME_UNTRUSTED
    if field == "wrong_key":
        data = make_test_name(challenge, scalar=2)
    elif field == "trailing":
        data += b"\x00"; expected = Errors.SW_TRUSTED_NAME_INVALID
    else:
        offset = {"version": 0, "network": 31, "address": 33, "name": 99,
                  "challenge": 107, "signature": len(data)-1, "der": 139,
                  "suffix": 106, "uppercase": 98}[field]
        data[offset] ^= 1
        if field in ("version", "der", "suffix", "uppercase"):
            expected = Errors.SW_TRUSTED_NAME_INVALID
        if field == "uppercase":
            data[98] = ord("A")
    with pytest.raises(ExceptionRAPDU) as exc:
        client.provide_trusted_name(bytes(data))
    assert exc.value.status == expected
    assert_reset(backend)


def test_qns_replay_and_pending_challenge(backend, qns_issuer):
    client = BoilerplateCommandSender(backend)
    start(backend)
    first = client.get_name_challenge()
    old = make_test_name(first)
    start(backend)
    second = client.get_name_challenge()
    assert first != second
    with pytest.raises(ExceptionRAPDU) as exc:
        client.provide_trusted_name(old)
    assert exc.value.status == Errors.SW_TRUSTED_NAME_UNTRUSTED
    assert_reset(backend)
    start(backend)
    client.get_name_challenge()
    with pytest.raises(ExceptionRAPDU) as exc:
        backend.exchange(cla=CLA, ins=InsType.SIGN_TX, p1=1, p2=0, data=native_tx()[:1])
    assert exc.value.status == Errors.SW_BAD_STATE
    assert_reset(backend)


@pytest.mark.parametrize("case", ["missing_challenge", "duplicate_challenge", "duplicate_name",
                                  "contact_while_pending", "contact_after_name", "after_bytes",
                                  "challenge_payload", "challenge_p1", "name_p2"])
def test_qns_session_guards(backend, qns_issuer, case):
    start(backend)
    client = BoilerplateCommandSender(backend)
    if case == "missing_challenge":
        command = lambda: client.provide_trusted_name(make_test_name(bytes(32)))
    elif case == "after_bytes":
        backend.exchange(cla=CLA, ins=InsType.SIGN_TX, p1=1, p2=0, data=native_tx()[:1])
        command = client.get_name_challenge
    elif case.startswith("challenge_"):
        command = lambda: backend.exchange(cla=CLA, ins=InsType.GET_NAME_CHALLENGE,
                                           p1=1 if case == "challenge_p1" else 0, p2=0,
                                           data=b"\x00" if case == "challenge_payload" else b"")
    else:
        payload = make_test_name(client.get_name_challenge())
        if case in ("duplicate_name", "contact_after_name"):
            client.provide_trusted_name(payload)
        if case.startswith("contact_"):
            command = lambda: backend.exchange(cla=CLA, ins=InsType.PROVIDE_CONTACT, p1=0, p2=0,
                                                data=contact_body(1, ADDRESS, "Alice") + bytes(32))
        elif case == "name_p2":
            command = lambda: backend.exchange(cla=CLA, ins=InsType.PROVIDE_TRUSTED_NAME, p1=0, p2=1,
                                                data=payload)
        else:
            command = client.get_name_challenge if case == "duplicate_challenge" else lambda: client.provide_trusted_name(payload)
    with pytest.raises(ExceptionRAPDU) as exc:
        command()
    expected = {"challenge_payload": Errors.SW_WRONG_DATA_LENGTH,
                "challenge_p1": Errors.SW_WRONG_P1P2, "name_p2": Errors.SW_WRONG_P1P2}.get(case, Errors.SW_BAD_STATE)
    assert exc.value.status == expected
    assert_reset(backend)


@pytest.mark.parametrize("field", ["address", "network", "high_network"])
def test_qns_transaction_mismatch(backend, qns_issuer, field):
    client = BoilerplateCommandSender(backend)
    attester = lambda c: make_test_name(c, chain_id=257 if field == "high_network" else
                                       2 if field == "network" else 1,
                                       address=b"\x22" * 64 if field == "address" else ADDRESS)
    with pytest.raises(ExceptionRAPDU) as exc:
        with client.sign_tx(PATH, native_tx(), trusted_name=attester):
            pass  # The asynchronous APDU error is raised when leaving the context.
    assert exc.value.status == Errors.SW_CONTACT_MISMATCH
    assert_reset(backend)


def test_qns_reject_review(backend, scenario_navigator, qns_issuer):
    client = BoilerplateCommandSender(backend)
    with pytest.raises(ExceptionRAPDU) as exc:
        with client.sign_tx(PATH, native_tx(), trusted_name=make_test_name):
            scenario_navigator.review_reject(test_name="test_qns_name_reject")
    assert exc.value.status == Errors.SW_DENY
    assert_reset(backend)


def test_qns_does_not_bypass_blind_signing(backend, qns_issuer):
    client = BoilerplateCommandSender(backend)
    with pytest.raises(ExceptionRAPDU) as exc:
        with client.sign_tx(PATH, native_tx(data=b"\xde\xad\xbe\xef"), trusted_name=make_test_name):
            pass  # Expect a policy refusal from the asynchronous response.
    assert exc.value.status == Errors.SW_DENY
    assert_reset(backend)


def test_qns_blind_review(backend, device, navigator, scenario_navigator, qns_issuer):
    enable_blind_signing(device, navigator)
    client = BoilerplateCommandSender(backend)
    with client.sign_tx(PATH, native_tx(data=b"\xde\xad\xbe\xef"), trusted_name=make_test_name):
        scenario_navigator.review_approve_with_warning(test_name="test_qns_name_blind")
    assert len(get_signature_chunks(backend, client.get_async_response().data)) == 4627
