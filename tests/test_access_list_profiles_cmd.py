"""Validate access lists across the combined contract/NFT/staking profiles."""
import pytest
from Crypto.Hash import keccak
from dilithium_py.ml_dsa import ML_DSA_87
from ragger.error import ExceptionRAPDU
from application_client.boilerplate_command_sender import BoilerplateCommandSender, CLA, InsType, Errors
from application_client.contract_calls import TEST_CONTRACT, example_calldata, make_test_descriptor
from application_client.nft_metadata import make_test_nft_metadata, multi_transfer_calldata, transfer_from_calldata
from application_client.staking import MIN_SHOR, TEST_CONTRACT as DEPOSIT_CONTRACT, synthetic_deposit
from application_client.token_calls import PATH, preimage, enable_nonce_and_hash
from application_client.transaction import build_transaction_preimage, encode_access_list
from application_client.transaction_helpers import SIGNING_CONTEXT, get_public_key_chunks, get_signature_chunks

ADDRESS, KEY = bytes.fromhex("44" * 64), bytes.fromhex("55" * 32)
PROFILES = ["contract", "nft721", "nft1155", "staking"]


def profile_transaction(profile, access_list):
    """Keep every field except the supplied access list unchanged."""
    if profile == "contract":
        return preimage(example_calldata(), contract=TEST_CONTRACT, access_list=access_list)
    if profile == "staking":
        return build_transaction_preimage(chain_id=1, nonce=3, gas_tip_cap=0,
                                          gas_fee_cap=2_550_000_000, gas=500_000,
                                          to=DEPOSIT_CONTRACT, value=MIN_SHOR * 10**9,
                                          data=synthetic_deposit(), access_list=access_list)
    data = (multi_transfer_calldata(2**256 - 1, 2**256 - 1) if profile == "nft1155"
            else transfer_from_calldata(42))
    return preimage(data, access_list=access_list)


def profile_metadata(request, profile):
    if profile == "contract":
        request.getfixturevalue("contract_issuer")
        return {"contract_descriptor": make_test_descriptor()}
    if profile == "staking":
        request.getfixturevalue("staking_profile")
        return {}
    request.getfixturevalue("nft_issuer")
    return {"nft_metadata": make_test_nft_metadata()}


@pytest.mark.parametrize("profile", PROFILES)
def test_profile_access_list(backend, request, device, navigator, scenario_navigator, profile):
    # Exercise maximum row counts: every profile shows nonce and transaction hash.
    metadata = profile_metadata(request, profile)
    enable_nonce_and_hash(backend, device, navigator)
    client = BoilerplateCommandSender(backend)
    client.get_public_key(PATH)
    public_key = get_public_key_chunks(backend)
    access_list = encode_access_list([(ADDRESS, [KEY, KEY]), (ADDRESS, [])])
    tx = profile_transaction(profile, access_list)
    finish = {"contract": r"^Sign contract call", "nft721": r"^Send NFT",
              "nft1155": r"^Send NFT", "staking": r"^Sign staking"}[profile]
    with client.sign_tx(PATH, tx, **metadata):
        scenario_navigator.review_approve(test_name=f"test_profile_access_list_{profile}",
                                          custom_screen_text=finish if device.is_nano else None)
    signature = get_signature_chunks(backend, client.get_async_response().data)
    assert ML_DSA_87.verify(public_key, keccak.new(digest_bits=256, data=tx).digest(),
                            signature, ctx=SIGNING_CONTEXT)
    for changed in (b"\xc0", encode_access_list([(bytes(64), [KEY, KEY]), (ADDRESS, [])]),
                    encode_access_list([(ADDRESS, [bytes(32), KEY]), (ADDRESS, [])])):
        digest = keccak.new(digest_bits=256, data=profile_transaction(profile, changed)).digest()
        assert not ML_DSA_87.verify(public_key, digest, signature, ctx=SIGNING_CONTEXT)
    with pytest.raises(ExceptionRAPDU) as exc:
        backend.exchange(cla=CLA, ins=InsType.SIGN_TX, p1=2, p2=1)
    assert exc.value.status == Errors.SW_BAD_STATE


@pytest.mark.parametrize("profile", PROFILES)
def test_profile_malformed_access_list(backend, request, profile):
    metadata = profile_metadata(request, profile)
    with pytest.raises(ExceptionRAPDU) as exc:
        with BoilerplateCommandSender(backend).sign_tx(
                PATH, profile_transaction(profile, b"\xc1\x80"), **metadata):
            pass
    assert exc.value.status == Errors.SW_TX_PARSING_FAIL
    with pytest.raises(ExceptionRAPDU) as exc:
        backend.exchange(cla=CLA, ins=InsType.SIGN_TX, p1=2, p2=1)
    assert exc.value.status == Errors.SW_BAD_STATE


@pytest.mark.parametrize("profile", PROFILES)
def test_profile_wrong_calldata_with_valid_access_list(backend, request, profile):
    """A valid list never authenticates an unsupported or inconsistent call."""
    metadata = profile_metadata(request, profile)
    tx = bytearray(profile_transaction(profile, encode_access_list([(ADDRESS, [KEY])])))
    if profile == "contract":
        calldata, offset, expected = example_calldata(), 0, Errors.SW_CONTRACT_CALL_MISMATCH
    elif profile == "staking":
        calldata, offset, expected = synthetic_deposit(), 260, Errors.SW_STAKING_DEPOSIT_INVALID
    else:
        calldata = (multi_transfer_calldata(2**256 - 1, 2**256 - 1) if profile == "nft1155"
                    else transfer_from_calldata(42))
        offset, expected = 0, Errors.SW_DENY
    # Change an argument/selector inside the encoded calldata, preserving canonical RLP.
    tx[tx.index(calldata) + offset] ^= 1
    with pytest.raises(ExceptionRAPDU) as exc:
        with BoilerplateCommandSender(backend).sign_tx(PATH, bytes(tx), **metadata):
            pass
    assert exc.value.status == expected
    with pytest.raises(ExceptionRAPDU) as exc:
        backend.exchange(cla=CLA, ins=InsType.SIGN_TX, p1=2, p2=1)
    assert exc.value.status == Errors.SW_BAD_STATE


def test_staking_rejects_nft_metadata(backend, staking_profile, nft_issuer):
    """Merged profiles must keep their mutually exclusive metadata policies."""
    tx = profile_transaction("staking", encode_access_list([(ADDRESS, [KEY])]))
    with pytest.raises(ExceptionRAPDU) as exc:
        with BoilerplateCommandSender(backend).sign_tx(
                PATH, tx, nft_metadata=make_test_nft_metadata(contract=DEPOSIT_CONTRACT)):
            pass
    assert exc.value.status == Errors.SW_BAD_STATE
