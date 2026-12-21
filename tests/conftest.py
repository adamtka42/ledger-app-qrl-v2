import pytest
from ragger.error import ExceptionRAPDU

from application_client.boilerplate_command_sender import Errors
from application_client.token_calls import start, provide
from application_client.token_metadata import make_test_metadata

###########################
### CONFIGURATION START ###
###########################

# You can configure optional parameters by overriding the value of ragger.configuration.OPTIONAL_CONFIGURATION
# Please refer to ragger/conftest/configuration.py for their descriptions and accepted values

#########################
### CONFIGURATION END ###
#########################

# Pull all features from the base ragger conftest using the overridden configuration
pytest_plugins = ("ragger.conftest.base_conftest", )


def pytest_addoption(parser):
    parser.addoption(
        "--token-metadata-test-key",
        action="store_true",
        help="Require token metadata verification with the test issuer (DEBUG=1 TOKEN_METADATA_TEST_KEY=1).",
    )
    parser.addoption(
        "--typed-filter-test-key", action="store_true",
        help="Require DEBUG=1 TYPED_FILTER_TEST_KEY=1 for authenticated format tests.",
    )


@pytest.fixture
def token_issuer(backend, request):
    start(backend)
    try:
        provide(backend, make_test_metadata())
    except ExceptionRAPDU as exc:
        if exc.status == Errors.SW_TOKEN_METADATA_NO_ISSUER:
            if request.config.getoption("--token-metadata-test-key"):
                pytest.fail("No token metadata issuer configured; expected DEBUG=1 TOKEN_METADATA_TEST_KEY=1")
            pytest.skip("Requires a build with DEBUG=1 TOKEN_METADATA_TEST_KEY=1")
        raise


@pytest.fixture
def typed_filter_issuer(backend, request):
    from ragger.bip import pack_derivation_path
    from application_client.boilerplate_command_sender import CLA, InsType
    from application_client.typed_data import PATH, permission_example, encode_typed_data
    from application_client.typed_filters import Format, make_test_filter
    doc = permission_example()
    payload = encode_typed_data(doc)
    backend.exchange(cla=CLA, ins=InsType.SIGN_TYPED_DATA, p1=0, p2=0,
                     data=pack_derivation_path(PATH) + len(payload).to_bytes(4, "big"))
    try:
        backend.exchange(cla=CLA, ins=InsType.PROVIDE_TYPED_FILTER, p1=0, p2=0,
                         data=make_test_filter(doc, "spender", Format.RAW, "Spender"))
    except ExceptionRAPDU as exc:
        if exc.status == Errors.SW_TYPED_FILTER_NO_ISSUER:
            if request.config.getoption("--typed-filter-test-key"):
                pytest.fail("No format issuer; expected DEBUG=1 TYPED_FILTER_TEST_KEY=1")
            pytest.skip("Requires DEBUG=1 TYPED_FILTER_TEST_KEY=1")
        raise
