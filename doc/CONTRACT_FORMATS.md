# Contract descriptor V2: formatted static arguments

V2 extends the existing authenticated contract descriptor with token amounts,
UTC dates and small enums. V1 encoding, signature domain and field behavior are
preserved. The command remains `PROVIDE_CONTRACT_DESCRIPTOR` (INS `0B`), during
SIGN_TX receiving, before the first transaction byte. No new APDU is required.

Both versions still describe all 1–3 ordered static 64-byte QRVM words. There are
no dynamic values, arrays, omitted arguments, nested calls or proxy resolution.
Native value must be zero and access lists empty, as in the original profile.
The issuer must verify the ABI and semantics of the actual chain/contract/selector;
the host cannot turn an arbitrary ABI into trusted clear signing. Neither version
proves bytecode identity or on-chain freshness.

## Authentication and bounds

The fixed prefix and text rules are unchanged: version, uint256 Chain ID,
64-byte contract, four-byte selector, length-prefixed operation, field count.
V2 uses version byte `02` and signs
`SHA256(ASCII("QRL-CONTRACT-DESCRIPTOR-V2") || body)` with the configured
`CONTRACT_DESCRIPTOR_PUBLIC_KEY`. The domain excludes a NUL and is different from
V1 and token metadata. A V1 signature cannot authenticate a V2 body.

V1 body limit is 169 bytes. V2 body limit is 183 bytes plus one DER signature of
8–72 bytes, so every accepted descriptor fits one short APDU (255 bytes).
Limits apply to the complete body; not every combination of maximum-length
operation, field labels and enum choices fits. Issuers must shorten text or use
fewer choices when necessary. The encoder rejects overflow rather than truncating.

## V2 fields

Each field starts with `kind:u8 | label_length:u8 | label:ASCII`. Text rules and
limits remain 24 for the operation and 12 for field/enum labels: start with an
ASCII letter, no trailing space, only letters, digits, space, hyphen, underscore.

| Kind | Meaning | Extra bytes after label |
| --- | --- | --- |
| 1 | Address | none |
| 2 | Raw uint256 | none |
| 3 | Boolean | none |
| 4 | Token amount | one byte: token-address source |
| 5 | Unix timestamp in seconds | none |
| 6 | Enum | count byte, then ordered `(code:u8, caption_length:u8, caption)` entries |

### Token amounts

Source `255` means the actual transaction target is the fungible token contract.
Sources `0..field_count-1` reference an argument explicitly described as Address.
References to numeric fields, absent fields and amount fields are rejected.
All token amounts in this static profile must refer to the same token because
there is one token metadata record per session.

Provide the existing issuer-signed token metadata (INS `0A`) either before or
after the V2 descriptor, before transaction bytes. It must match the full Chain
ID and the referenced token address. Symbol and decimals come from that verified
record, not new host-chosen fields. Amounts are canonical uint256 values in the
low 32 bytes of a QRVM word and are displayed exactly, e.g. `12.5 TKN` for raw
12500000 and six decimals. No rounding or price conversion is performed; the
maximum uint256 remains an exact amount, not an `Unlimited` approval.

A descriptor with any amount requires token metadata. A descriptor without
amounts rejects an accompanying token record; this preserves the V1 mutual
exclusion policy and prevents ignored annotations. When a descriptor is supplied,
its complete operation is reviewed rather than a parallel selector-based token
view that could omit described arguments.

### Dates

Canonical values 0..253402300799 are shown as `YYYY-MM-DD HH:MM:SS UTC`, covering
1970-01-01 through 9999-12-31. Gregorian leap years are handled, including 2000,
2100 and 2400. No local timezone, device clock, rounding or expiry decision is
used. Zero means the Unix epoch, not `No expiry`. Values outside this range or
with nonzero upper padding abort matching; they are never truncated to 64 bits.

### Enums

There are at most four choices across the whole descriptor, using one bounded
choice pool. Each enum must have at least one choice. Codes are 0..255 and must
strictly increase; captions must be unique within that enum. The calldata word
must be zero-padded above its last byte and its code must exist in the signed
mapping. Unknown codes abort the request. The review shows both the attested
caption and the actual code, e.g. `Hold (2)`.

## Review and errors

Existing numbered labels on touch devices and `Arg N` with the full label in the
value on Nano are preserved. Touch devices place `UTC` on a separate line so its
letters cannot be split across lines. Formatting changes neither the transaction bytes
nor its Keccak hash or ML-DSA signing context. The full contract address, native
value, fees and optional nonce/hash remain displayed. V1 snapshots stay valid.

Malformed descriptors use `SW_CONTRACT_DESCRIPTOR_INVALID`; a bad signature or
wrong signature domain uses `SW_CONTRACT_DESCRIPTOR_UNTRUSTED`. Wrong/missing
asset metadata, bad timestamp or unknown enum code cause `SW_CONTRACT_CALL_MISMATCH`
(`6A89`), including when blind signing is enabled. Order/state errors still abort
with `SW_BAD_STATE`. A recognized descriptor never silently downgrades to blind
signing. Default builds without issuers retain the existing no-issuer errors.

## Build and manual demo

```sh
make DEBUG=1 TOKEN_METADATA_TEST_KEY=1 CONTRACT_DESCRIPTOR_TEST_KEY=1
tests/venv/bin/python examples/contract_formats.py --test-key --dry-run
tests/venv/bin/python examples/contract_formats.py --test-key --url http://127.0.0.1:5003
```

The synthetic setOrder(uint256,uint256,uint8) example shows `12.5 TKN`,
`2027-01-15 08:00:00 UTC` and `Hold (2)`. It performs no node access or broadcast
and verifies the returned ML-DSA signature. Test keys are public and forbidden in
release builds. For independently configured development authorities use
`--issuer-key` and optionally `--token-issuer-key`.

## Regression coverage

The unit and device tests include two independent enums sharing the choice pool,
duplicate codes/captions across different enums, non-index enum codes, zero/five
choices with otherwise valid packets, the pool's cumulative limit, token references
at the field-count boundary, and two amounts after an address argument. Both amount
bindings are checked independently. A real `transfer` selector accepted by the token
decoder is also reviewed with a descriptor to enforce descriptor precedence.

The date range remains 1970–9999 UTC. A special no-expiry marker requires a separate
signed semantic policy and is not inferred for a generic `DATETIME` field.
