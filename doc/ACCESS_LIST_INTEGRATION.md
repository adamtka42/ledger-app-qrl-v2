# Access-list integration validation

`integration/access-list-contracts` combines the access-list branch (based on
`feat/token-transfer-from-clear-signing`) with `feat/nft-clear-signing` and
`feat/staking-deposit-clear-signing`. The NFT branch also includes contract-call
clear signing. This is an integration branch; the original feature branches keep
their own PR scope and history.

All recognized profiles accept canonical type-2 access lists. The shared stream
parser validates the list before selecting a clear-signing profile. Lists do not
authenticate calldata: unknown operations still require blind signing, mismatched
verified contract descriptors still fail, and invalid recognized staking deposits
are still rejected. A malformed list always aborts with `B005`.

The additional `Access list` row shows entry and storage-key counts; duplicates
are counted separately. It does not grant spending permission. Every original
list byte remains covered by the transaction signature.

Review capacity includes nonce, transaction hash and the optional access-list
row: 15 pairs for staking, 14 for contract calls and operator NFT transfers, and
12 for token `transferFrom`. Compile-time assertions and unit tests cover these
bounds; the runtime guard still aborts instead of overflowing the array.

Build a test profile, replacing the SDK for other devices:

```sh
make -j8 BOLOS_SDK="$FLEX_SDK" DEBUG=1 TOKEN_METADATA_TEST_KEY=1 \
  CONTRACT_DESCRIPTOR_TEST_KEY=1 STAKING_DEPOSIT_TEST_PROFILE=1
cmake -S unit-tests -B /tmp/qrl-integration-unit
cmake --build /tmp/qrl-integration-unit -j8
ctest --test-dir /tmp/qrl-integration-unit --output-on-failure
cd tests
pytest --device flex --token-metadata-test-key --contract-descriptor-test-key \
  --staking-deposit-test-profile
```

`test_access_list_profiles_cmd.py` exercises contract calls, ERC-721, ERC-1155
and staking with blind signing disabled, including full reviews with nonce and
hash. It verifies ML-DSA signatures, rejects signatures after list address/key
changes or removal, and checks rejection of malformed nested RLP. The existing
access-list tests cover native transfers, token transfer/approve/transferFrom,
user rejection and malformed lists with blind signing enabled and disabled.

This combination does not include the separate personal-message, typed-data,
permit, network-names or app-configuration branches. Their eventual integration
needs a new build and memory/stack check. Emulator tests do not measure peak
stack usage on physical hardware. Test issuer keys and the staking test profile
are demonstration settings, not a production deployment configuration.

## Validation on 2026-11-27

- Builds on Nano S+, Nano X, Stax and Flex, with and without test issuer/staking
  settings: no warnings.
- Unit suites: 21/21, including Nano/touch review variants without staking.
- Full Speculos regression: 295 passed and 2 conditional skips per model.
- Five additional profile-boundary regressions passed per model, including
  invalid calldata with a valid access list and mixed staking/NFT metadata.
- Default-settings subset: 32 passed and 3 issuer-dependent skips per model.
- Four new profile review scenarios per model: 302 checked PNG snapshots.
- clang-format, pylint, mypy and codespell: clean.
- Nano X test-profile linker stack reservation: 21,076 bytes (floor 20,500).
  This is reserved capacity, not a measurement of peak stack use.

The original access-list PR additionally has 11/11 unit suites and 28 ordinary
snapshot comparisons passing after the `entry`/`entries` label update. Its
previous complete regression and parser fuzzing results are unchanged: the
follow-up only changes the label and expected screen contents.
