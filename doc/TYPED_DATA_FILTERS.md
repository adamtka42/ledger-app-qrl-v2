# Authenticated typed-data formats V1

This profile adds signed field labels, token amounts and UTC dates to QRL Typed
Structured Data v1. The message's canonical VM64 hash and ML-DSA context remain
unchanged. All domain/message fields, their canonical paths and their types stay
on the mandatory review path. A supplied format never authorizes hidden fields.
Without records, the existing generic/Permit review remains unchanged.

## Session and authentication

Start `SIGN_TYPED_DATA` (`0C`) with the existing path and declared payload length.
Before the first payload byte, provide zero to four individually signed records
using `PROVIDE_TYPED_FILTER` (`CLA E0`, `INS 13`, `P1=P2=00`). Optional token
metadata uses the existing `0A` command before or after these records. Then send
the entire existing typed-data payload and navigate the review as usual.

Each record is authenticated with the independently configured P-256 authority:
`make TYPED_FILTER_PUBLIC_KEY=04<x><y>`. The build validates the public point and
rejects the public test authority as a production key. No authority is configured
by default. The emulator-only `TYPED_FILTER_TEST_KEY=1` requires `DEBUG=1`; its UI
says `TEST typed formats`. Token metadata still has its own existing authority.
Private signing credentials do not belong in firmware or wallet distributions.

The issuer signs `SHA256(ASCII("QRL-TYPED-FILTER-V1") || body)` (no NUL), followed
by the ECDSA signature in DER. The device verifies that signature before storing
the parsed record in temporary NVM. Definitions and domain values are then hashed
locally from the complete message; the host never supplies a digest to sign.

## Record body

| Field | Size |
| --- | --- |
| Version `01` | 1 |
| Schema binding | 32 |
| Domain binding | 32 |
| Message field name length and ASCII identifier | 1 + 1..24 |
| Kind: raw `01`, token amount `02`, UTC datetime `03` | 1 |
| Display label length and ASCII label | 1 + 1..24 |
| For amount only: token field name length and identifier | 1 + 0..24 |
| DER signature, outside the body | 8..72 |

Schema binding is Keccak-256 of the entire canonical binary schema prefix of the
existing payload: version/type-count/primary-index plus every ordered type/field
definition, including unused types. Domain binding is the existing VM64 domain
struct hash, covering all declared domain values, including name, version, full
uint256 Chain ID, 64-byte verifying contract and optional salt. A changed schema,
field order, primary type, contract, network, name, version or salt cannot reuse
an old record. Both nonzero Chain ID and nonzero verifying contract are required.

Identifiers follow existing field-name rules: leading ASCII letter or underscore,
then ASCII letters/digits/underscores. Display labels start with an ASCII letter,
allow letters/digits/space/underscore/hyphen, have no trailing space and cannot
contain control characters. Maximum body is 141 bytes, plus a DER suffix, fitting
one short APDU. There is no JSON, ABI or serialized C structure on the wire.

All records in one session must share both bindings. Duplicate target names,
more than four records and unsupported kinds are rejected. Targets are **top-level
primitive message fields**. Domain labels, arrays and nested targets are not
supported yet; unfiltered nested/array values remain in the full generic review.
Removing an optional record retains that field's generic review. There is no
signed filter-count promise or field-discard operation in this first profile.

## Formatting and asset binding

Raw preserves the original primitive rendering. Token amounts and dates require
an unsigned integer of at most 256 bits; the declared width and all padding are
validated before formatting. Token amounts use exact decimal scaling and the
symbol from existing authenticated token metadata. An empty token field name
selects `domain.verifyingContract`; a nonempty one selects a top-level, non-array
address field, even when it follows the amount in the payload. Every amount must
match the same cached token record and the full domain Chain ID. Supplying token
metadata to formats with no amount is rejected rather than silently ignored.
Maximum amounts remain exact numbers, never inferred unlimited permissions.

A `DATETIME` field uses `Unlimited` for the maximum of its declared unsigned
type, including narrower types such as `uint48`. Other values must be Unix
seconds from 0 through 253402300799 inclusive. Later dates reject the formatted
message with `6A99`. A recognized Permit without filters uses `No expiry date`
for the maximum of `uint256` and rejects other dates after 9999 with `6A80`.

A hash-only pass validates the complete message and records value offsets. After
binding the formats, the device replays parsing to create the full review and
checks that the digest is identical. Every field retains its canonical path/type
header. Signed labels are displayed within that field's header, and formatted
values use device-owned titles so an issuer label cannot impersonate `Sign with`
or other device rows. The usual title is `Value N`. If a string requires hex
review, the device marks its header with `hex` and uses `Hex value N` on each
fragment, even with a signed raw label. All fragments remain mandatory on Nano and touch
devices. Dates use a line break between date and time to keep UTC together.

Format records take precedence over the specialised Permit view. This prevents a
recognised Permit schema from silently overriding a supplied signed format.
The large parser and staged NVM are released/erased through the existing lifecycle;
format storage is erased too, including after interrupted erasure/app restart.

## Status words

| Status | Meaning |
| --- | --- |
| `6A96` | Malformed, duplicate, excessive or inconsistent records |
| `6A97` | Signature/authentication failed |
| `6A98` | No format authority configured |
| `6A99` | Supplied formats do not match the final message/metadata or cannot be fully reviewed |
| `B007` | Wrong session or records after payload bytes |
| `6A86` | Wrong P1/P2 |

Failures cancel the session and signature export. There is no silent fallback
when a supplied record fails; the existing generic path is used only when no
records were supplied. A new request never reuses prior formats.

## Development and manual demo

```sh
# In the builder with the desired SDK, e.g. Flex:
make DEBUG=1 TOKEN_METADATA_TEST_KEY=1 TYPED_FILTER_TEST_KEY=1
# Against an already-running Speculos HTTP API:
tests/venv/bin/python examples/typed_formats.py --test-key --dry-run
tests/venv/bin/python examples/typed_formats.py --test-key --url http://127.0.0.1:5003
```

The demo uses a synthetic SpendingPermission, TKN with six decimals, and verifies
the returned ML-DSA signature. It never queries a node or broadcasts a message.
Tests: `ctest --test-dir unit-tests/build --output-on-failure`, then the regular
pytest suite with `--token-metadata-test-key --typed-filter-test-key`; new cases
are in `tests/test_typed_filters_cmd.py`. Fuzzing target: `fuzz_typed_filters`.

## Further work

Track authenticated field selection/discarding with completeness checks, nested
paths and array targets, additional Ethereum-style filters (trusted names,
embedded calldata), issuer certificate rotation and broader capacity separately.
Keep the current receive-then-review architecture initially. This is a QRL profile
inspired by Ethereum's filtering, not binary compatibility with INS `1E`.
