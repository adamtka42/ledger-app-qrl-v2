# Unit tests

## Prerequisite

Be sure to have installed:

- CMake >= 3.10
- CMocka >= 1.1.5
- OpenSSL development headers/libraries (`libssl-dev`) for staking tests; firmware uses the Ledger SDK.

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

`test_access_list` validates nested access-list RLP, exact QRVM address/key lengths,
empty and duplicate entries, all APDU split points for small vectors, and large
lists near the existing 64 KiB transaction cap. Invalid lists must fail for all
chunk sizes; parser reset clears the nested state and counters. The transaction
review test also checks all 12 rows with transferFrom, an access list, nonce and hash.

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
rows with both optional nonce and transaction hash enabled (11 review pairs).
`test_transaction_builder` checks the shared Python RLP builder against existing
native/token transaction vectors and canonical length/integer boundaries. It runs
without an emulator or third-party Python packages.
`test_token_metadata_key` checks build-time issuer key validation, including
off-curve points, coordinate ranges, malformed encodings, and the test-key gate.
It requires Python 3 and can also run with `python3 unit-tests/test_token_metadata_key.py`
from the repository root.
`test_staking_target` compiles the production target matcher for chain 257 and
checks the complete network/address binding, including rejection of chain 1
with the same low byte. The staking review tests check the exact displayed
validator root, withdrawal address, and RANDAO value against a fixed go-qrl vector.
The combined review tests exercise access lists with the maximum optional rows
for contract calls (14 pairs), NFT operator transfers (14) and staking (15),
including the default firmware variants without a pinned staking profile.

Device tests in `tests/test_token_transfer_cmd.py`,
`tests/test_token_transfer_from_cmd.py` and `tests/test_token_approval_cmd.py` verify real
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

Access-list device tests are in `tests/test_access_list_cmd.py`; native cases run
without an issuer, while token cases use `--token-metadata-test-key`. All tests
compare existing snapshots unless explicitly run with `--golden_run`.
