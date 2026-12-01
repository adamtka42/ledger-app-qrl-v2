# Unit tests

## Prerequisite

Be sure to have installed:

- CMake >= 3.10
- CMocka >= 1.1.5

and for code coverage generation:

- lcov >= 1.14

## Overview

In `unit-tests` folder, compile with

```shell
cmake -Bbuild -H. && make -C build
```

and run tests with

```shell
CTEST_OUTPUT_ON_FAILURE=1 make -C build test
```

`test_validate_transaction` exercises the real transaction approval callback
with mocked signing and verification. It checks request/state guards, full
context erasure on rejection or failure, and export only after successful
self-verification, including when an earlier signature export was unfinished.
The device regression tests in `tests/test_sign_cmd.py` also reject stale
signature export after a new first block and after receiving partial data.
The shared request reset is checked for clearing the persistent export flag
after cancellation/restart, preserving settings and buffers, and avoiding NVM
writes when the flag is already clear.

`test_transaction_review` exercises the real review and approval callbacks with
injected address-derivation, formatting, signing and verification failures.
It checks that failed preparation clears the session and returns to the home
screen, and that clear/blind reviews show a failure instead of a signed status
when signing or self-verification fails.

`test_tx_stream` also checks retained calldata prefixes for arbitrary lengths,
including buffer boundaries and larger streamed payloads, across APDU splits.
`test_token_transfer` covers the 64-byte QRVM transfer/approve/transferFrom ABI, every transaction
split point, token/network binding, metadata parsing, and exact amount formatting.
It also distinguishes limited, zero/revoked and unlimited approvals, and checks
all transferFrom arguments, canonical uint256 padding and every stream boundary.
`test_transaction_review` verifies the separate signing-account and token-owner
rows with both optional nonce and transaction hash enabled (11 review pairs,
or 12 when a contact name is also present).
`test_transaction_builder` checks the shared Python RLP builder against existing
native/token transaction vectors and canonical length/integer boundaries. It runs
without an emulator or third-party Python packages.
`test_token_metadata_key` checks build-time issuer key validation, including
off-curve points, coordinate ranges, malformed encodings, and the test-key gate.
It requires Python 3 and can also run with `python3 unit-tests/test_token_metadata_key.py`
from the repository root.
Device tests in `tests/test_token_transfer_cmd.py`, `tests/test_token_transfer_from_cmd.py`
and `tests/test_token_approval_cmd.py` verify real
metadata signatures and ML-DSA transaction signatures in Speculos. Positive
device tests require `DEBUG=1 TOKEN_METADATA_TEST_KEY=1` and should run with
`--token-metadata-test-key` so a missing issuer fails rather than skips; see
`APP_SPECIFICATION.md` for issuer configuration and the APDU sequence.

## Generate code coverage

Just execute in `unit-tests` folder

```shell
./gen_coverage.sh
```

it will output `coverage.total` and `coverage/` folder with HTML details (in `coverage/index.html`).

`test_trusted_contact` checks canonical name/body encoding and full network/address
binding. `test_contact_session` runs the actual registration/provision handlers
and contact UI with SDK mocks, including denial, derivation/HMAC failures, secret
cleanup and cancellation of an older signature export. `test_contact_client`
checks Python encoding without third-party dependencies. The transaction review
suite also checks a contact in the largest transferFrom review and rejects an
inconsistent cached name. Device tests live in `tests/test_contacts_cmd.py`;
see [CONTACTS.md](../doc/CONTACTS.md) for manual demos and protocol details.

`test_trusted_name` checks QNS wire framing and lowercase `.qrl` name limits.
The two `test_trusted_name_session_*` variants cover issuer-present/absent flows,
challenge binding and erasure, order guards and mocked RNG/signature failures.
`test_signed_metadata` checks the shared domain-separated verifier, and
`test_qns_name_key` exercises the real Makefile's QNS issuer settings.
Device tests: `tests/test_trusted_name_cmd.py`, with `--qns-name-test-key` and
`DEBUG=1 QNS_NAME_TEST_KEY=1`; combine with the token test flag for token cases.
