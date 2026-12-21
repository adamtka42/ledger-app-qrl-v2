"""Verify network metadata separately from the transaction it describes."""

import pytest
from Crypto.Hash import keccak
from dilithium_py.ml_dsa import ML_DSA_87
from ragger.bip import pack_derivation_path
from ragger.error import ExceptionRAPDU

from application_client.boilerplate_command_sender import BoilerplateCommandSender, CLA, Errors, InsType
from application_client.network_info import make_test_network_info
from application_client.transaction import build_transaction_preimage
from application_client.transaction_helpers import SIGNING_CONTEXT, get_public_key_chunks, get_signature_chunks

PATH = "m/44'/238'/0'/0/0"
CHAIN = 3151908
INFO = make_test_network_info(CHAIN, "Devnet", "DEV")


def _reject(client, data, status):
    with pytest.raises(ExceptionRAPDU) as exc:
        client.provide_network_info(data)
    assert exc.value.status == status


def test_network_info_issuer(backend, request):
    client = BoilerplateCommandSender(backend)
    if request.config.getoption("--network-info-test-key"):
        assert client.provide_network_info(INFO).data == b""
    else:
        _reject(client, INFO, Errors.SW_NETWORK_INFO_NO_ISSUER)


@pytest.fixture
def network_client(backend, request):
    if not request.config.getoption("--network-info-test-key"):
        pytest.skip("Requires DEBUG=1 NETWORK_INFO_TEST_KEY=1")
    return BoilerplateCommandSender(backend)


@pytest.mark.parametrize("p1,p2", [(1, 0), (0, 1)])
def test_network_info_parameters(backend, p1, p2):
    with pytest.raises(ExceptionRAPDU) as exc:
        backend.exchange(cla=CLA, ins=0x30, p1=p1, p2=p2, data=INFO)
    assert exc.value.status == Errors.SW_WRONG_P1P2


@pytest.mark.parametrize("descriptor", [
    b"", INFO[:-1], INFO + b"\x00", b"\x02" + INFO[1:],
    make_test_network_info(0, "Other", "QRL"),
    make_test_network_info(1, "Other", "DEV"),
    make_test_network_info(1337, "Other", "DEV"),
    make_test_network_info(32382, "Other", "DEV"),
    make_test_network_info(CHAIN, "mAiNnEt", "DEV"),
    make_test_network_info(CHAIN, "A\x00B", "DEV"),
    make_test_network_info(CHAIN, "Devnet", "dEV"),
], ids=["empty", "truncated", "trailing", "version", "zero", "mainnet", "testnet",
        "betanet", "reserved", "nul", "symbol"])
def test_network_info_invalid(backend, descriptor):
    _reject(BoilerplateCommandSender(backend), descriptor, Errors.SW_NETWORK_INFO_INVALID)


@pytest.mark.parametrize("offset", [32, 34, 41, -1], ids=["chain", "name", "symbol", "signature"])
def test_network_info_signature(network_client, offset):
    altered = bytearray(INFO)
    altered[offset] ^= 1
    _reject(network_client, bytes(altered), Errors.SW_NETWORK_INFO_UNTRUSTED)


@pytest.mark.parametrize("name", ["Mainnet 2", "Mainnet2", "QRL Mainnet", "A2beTAnet9",
                                  "Dev TeStNeT 2", "XTestnet Testnet", "mainnet-2", "QRL_TESTNET"])
def test_network_info_reserved_word(backend, name):
    data = make_test_network_info(CHAIN, name, "DEV")
    _reject(BoilerplateCommandSender(backend), data, Errors.SW_NETWORK_INFO_INVALID)


@pytest.mark.parametrize("name", ["Testnets", "Mainnetwork", "Devnet", "XMainnet", "AlphaBetaNet"])
def test_network_info_distinct_word(network_client, name):
    data = make_test_network_info(CHAIN, name, "DEV")
    assert network_client.provide_network_info(data).data == b""


def test_network_info_busy(backend):
    client = BoilerplateCommandSender(backend)
    backend.exchange(cla=CLA, ins=InsType.SIGN_TX, p1=0, p2=0, data=pack_derivation_path(PATH))
    _reject(client, INFO, Errors.SW_BAD_STATE)
    # The rejected upload must leave the signing session open.
    backend.exchange(cla=CLA, ins=InsType.SIGN_TX, p1=1, p2=0, data=b"\x02")


def _review(client, navigator, chain_id, snapshot):
    tx = build_transaction_preimage(chain_id=chain_id, nonce=0, gas_tip_cap=1_000_000_000,
                                    gas_fee_cap=2_550_000_000, gas=21_000, to=b"\x44" * 64, value=10**18)
    client.get_public_key(PATH)
    public_key = get_public_key_chunks(client.backend)
    with client.sign_tx(PATH, tx):
        navigator.review_approve(test_name=snapshot)
    response = client.get_async_response()
    assert response is not None
    _reject(client, INFO, Errors.SW_BAD_STATE)
    signature = get_signature_chunks(client.backend, response.data)
    digest = keccak.new(digest_bits=256, data=tx).digest()
    assert ML_DSA_87.verify(public_key, digest, signature, ctx=SIGNING_CONTEXT)


def test_network_info_cache(network_client, scenario_navigator):
    network_client.provide_network_info(INFO)
    _review(network_client, scenario_navigator, CHAIN, "test_network_info_devnet")
    # A bad replacement cannot evict or modify the previous authenticated record.
    _reject(network_client, INFO.replace(b"DEV", b"BAD"), Errors.SW_NETWORK_INFO_UNTRUSTED)
    _review(network_client, scenario_navigator, CHAIN, "test_network_info_devnet")
    network_client.provide_network_info(make_test_network_info(CHAIN + 1, "Other", "XYZ"))
    _review(network_client, scenario_navigator, CHAIN, "test_network_info_evicted")


def test_network_info_maximum(network_client, scenario_navigator):
    chain_id = 2**256 - 1
    network_client.provide_network_info(make_test_network_info(chain_id, "W" * 16, "W" * 8))
    _review(network_client, scenario_navigator, chain_id, "test_network_info_maximum")
