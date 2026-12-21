"""Access lists preserve clear signing; malformed nested RLP is always rejected."""
import pytest

from Crypto.Hash import keccak
from dilithium_py.ml_dsa import ML_DSA_87
from ragger.backend import RaisePolicy
from ragger.error import ExceptionRAPDU

from application_client.boilerplate_command_sender import BoilerplateCommandSender, CLA, InsType, Errors
from application_client.token_calls import PATH, preimage, enable_nonce_and_hash, enable_blind_signing
from application_client.token_metadata import make_test_metadata, transfer_calldata, approval_calldata, transfer_from_calldata
from application_client.transaction import build_transaction_preimage, encode_access_list, rlp_encode_bytes, rlp_encode_list
from application_client.transaction_helpers import SIGNING_CONTEXT, get_public_key_chunks, get_signature_chunks

ADDRESS = b"\x44" * 64
KEY = b"\x55" * 32
OWNER = b"\x33" * 64


def native_preimage(access_list, data=b""):
    return build_transaction_preimage(chain_id=1, nonce=3, gas_tip_cap=0,
                                      gas_fee_cap=2_550_000_000, gas=500_000, to=b"\x11" * 64,
                                      value=10**18, data=data, access_list=access_list)


@pytest.mark.parametrize("case,entries,decision", [
    ("address_only", [(ADDRESS, [])], "approve"),
    ("keys", [(ADDRESS, [KEY, bytes(32)]), (bytes(64), [])], "approve"),
    ("duplicates", [(ADDRESS, [KEY, KEY]), (ADDRESS, [KEY])], "approve"),
    ("reject", [(ADDRESS, [KEY])], "reject"),
])
def test_native_access_list(backend, scenario_navigator, monkeypatch, case, entries, decision):
    client = BoilerplateCommandSender(backend)
    client.get_public_key(PATH)
    public_key = get_public_key_chunks(backend)
    tx = native_preimage(encode_access_list(entries))
    name = f"test_native_access_list_{case}"
    if decision == "reject":
        # Compare the rejection status and home screen before checking SW_DENY.
        with monkeypatch.context() as policy:
            with client.sign_tx(PATH, tx):
                policy.setattr(backend, "raise_policy", RaisePolicy.RAISE_NOTHING)
                scenario_navigator.review_reject(test_name=name)
            assert client.get_async_response().status == Errors.SW_DENY
        with pytest.raises(ExceptionRAPDU) as exc:
            backend.exchange(cla=CLA, ins=InsType.SIGN_TX, p1=2, p2=1)
        assert exc.value.status == Errors.SW_BAD_STATE
        return
    with client.sign_tx(PATH, tx):
        scenario_navigator.review_approve(test_name=name)
    signature = get_signature_chunks(backend, client.get_async_response().data)
    assert ML_DSA_87.verify(public_key, keccak.new(digest_bits=256, data=tx).digest(),
                            signature, ctx=SIGNING_CONTEXT)
    for changed in (encode_access_list([(b"\x66" * 64, [KEY])]),
                    encode_access_list([(ADDRESS, [b"\x77" * 32])]), b"\xc0"):
        digest = keccak.new(digest_bits=256, data=native_preimage(changed)).digest()
        assert not ML_DSA_87.verify(public_key, digest, signature, ctx=SIGNING_CONTEXT)


@pytest.mark.parametrize("operation", ["transfer", "approve", "transferFrom"])
def test_token_access_list(backend, token_issuer, device, navigator, scenario_navigator, operation):
    # The transferFrom case fills all 12 review slots, including both optional rows.
    if operation == "transferFrom":
        enable_nonce_and_hash(backend, device, navigator)
    client = BoilerplateCommandSender(backend)
    client.get_public_key(PATH)
    public_key = get_public_key_chunks(backend)
    data = {"transfer": transfer_calldata(10_000_000),
            "approve": approval_calldata(10_000_000),
            "transferFrom": transfer_from_calldata(10_000_000, OWNER)}[operation]
    access_list = encode_access_list([(ADDRESS, [KEY, bytes(32)])])
    tx = preimage(data, access_list=access_list)
    with client.sign_tx(PATH, tx, token_metadata=make_test_metadata()):
        scenario_navigator.review_approve(test_name=f"test_token_access_list_{operation}",
                                          custom_screen_text=r"^Approve token" if
                                          device.is_nano and operation == "approve" else None)
    signature = get_signature_chunks(backend, client.get_async_response().data)
    digest = keccak.new(digest_bits=256, data=tx).digest()
    assert ML_DSA_87.verify(public_key, digest, signature, ctx=SIGNING_CONTEXT)
    changed = preimage(data, access_list=encode_access_list([(ADDRESS, [b"\x66" * 32])]))
    assert not ML_DSA_87.verify(public_key, keccak.new(digest_bits=256, data=changed).digest(),
                                signature, ctx=SIGNING_CONTEXT)


@pytest.mark.parametrize("data", [transfer_calldata(10_000_000), b"\xde\xad\xbe\xef"])
def test_access_list_does_not_clear_sign_unknown_calls(backend, data):
    # A list does not authenticate a token or decode an unknown operation.
    client = BoilerplateCommandSender(backend)
    tx = preimage(data, access_list=encode_access_list([(ADDRESS, [KEY])]))
    with pytest.raises(ExceptionRAPDU) as exc:
        with client.sign_tx(PATH, tx):
            pass
    assert exc.value.status == Errors.SW_DENY


def bad_lists():
    address = rlp_encode_bytes(ADDRESS)
    key = rlp_encode_bytes(KEY)
    return [
        b"\x80", b"\xc1\x80", b"\xc1\xc0", b"\xc1\xf8",
        # Byte strings instead of tuples. Only the long form can fit a valid address.
        rlp_encode_list([rlp_encode_bytes(address + b"\xc0")]),
        rlp_encode_list([rlp_encode_bytes(b"\x80\xc0")]),
        rlp_encode_list([rlp_encode_list([address])]),
        rlp_encode_list([rlp_encode_list([rlp_encode_bytes(bytes(20)), b"\xc0"])]),
        rlp_encode_list([rlp_encode_list([address, b"\x80"])]),
        rlp_encode_list([rlp_encode_list([address, rlp_encode_list([rlp_encode_bytes(bytes(31))])])]),
        rlp_encode_list([rlp_encode_list([address, rlp_encode_list([rlp_encode_bytes(bytes(33))])])]),
        rlp_encode_list([rlp_encode_list([address, rlp_encode_list([b"\xc0"])])]),
        rlp_encode_list([rlp_encode_list([address, rlp_encode_list([key]), b"\x80"])]),
        rlp_encode_list([rlp_encode_list([address, rlp_encode_list([b"\xb8\x20" + KEY])])]),
    ]


@pytest.mark.parametrize("access_list", bad_lists())
@pytest.mark.parametrize("blind", [False, True])
def test_invalid_access_lists_abort(backend, device, navigator, access_list, blind):
    if blind:
        enable_blind_signing(device, navigator)
    client = BoilerplateCommandSender(backend)
    with pytest.raises(ExceptionRAPDU) as exc:
        with client.sign_tx(PATH, native_preimage(access_list)):
            pass
    assert exc.value.status == Errors.SW_TX_PARSING_FAIL
    with pytest.raises(ExceptionRAPDU) as exc:
        backend.exchange(cla=CLA, ins=InsType.SIGN_TX, p1=2, p2=1)
    assert exc.value.status == Errors.SW_BAD_STATE
    with pytest.raises(ExceptionRAPDU) as exc:
        backend.exchange(cla=CLA, ins=InsType.SIGN_TX, p1=1, data=b"\0")
    assert exc.value.status == Errors.SW_BAD_STATE
