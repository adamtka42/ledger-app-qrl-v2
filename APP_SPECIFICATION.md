# Technical Specification

## About

This documentation describes the APDU messages interface to communicate with the QRL v2.0 application.

The application covers the following functionalities :

- Get a public QRL v2.0 address given a BIP 32 path
- Sign a QRL v2.0 transaction given a BIP 32 path and RLP encoded transaction data
- Sign a readable personal message using the QRL signed-message format
- Sign QRL Typed Structured Data v1 with a full on-device field review
- Retrieve the QRL v2.0 app version
- Retrieve the QRL v2.0 app name

The application interface can be accessed over HID or BLE

## APDUs

### GET QRL v2.0 PUBLIC ADDRESS

#### Description

This command returns the public QRL v2.0 address for the given BIP 32 path.

The address can be verified on the device before being returned.

#### Coding

##### `Command`

| CLA | INS   | P1   | P2    | Lc  |
| --- | ---   | ---  | ---   | --- |
| E0  |  05   |  01  | 00    | 21  | 

##### `Input data`

| Description                                                      | Length |
| ---                                                              | ---    |
| Number of BIP 32 derivations to perform (always 5)               | 1      |
| Purpose (`0x8000002C`)                                           | 4      |
| Coin type (`0x800000EE`)                                         | 4      |
| Account                                                          | 4      |
| Change                                                           | 4      |
| Address                                                          | 4      |

##### `Output data`

| Description                                                      | Length |
| ---                                                              | ---    |
| Prefix (`Q`)                                                     | 1      |
| Address                                                          | 64     |

### SIGN QRL v2.0 TRANSACTION

#### Description

This command signs a QRL v2.0 transaction after having the user validate the transactions parameters.

The signing session becomes active only after the first block's BIP32 path has
been validated. Transaction data blocks (`P1=01` or `P1=02, P2=00`) are accepted
only while that session is receiving data. If the signing handler rejects a
path, transaction data, or command parameters, the session is discarded. The
host must send a new first block before retrying; continuing a discarded session
returns `SW_BAD_STATE` (`B007`). A new first block also replaces any previous
signing session, including when the new path is empty or malformed.

First and continuation blocks (`P1=00/01`) require `P2=00`. Signature export
uses `P1=02, P2=01..11` (hexadecimal) with an empty payload and is authorized
only for the current approved transaction after successful signature
self-verification. An unfinished export from a previous request does not
authorize a new receiving session. Rejected or failed signing requests are
discarded before returning their status word.

Resetting a request also clears the persistent signature-export flag. This
happens on app startup, when a new signing or public-key request replaces the
old session, and when a signing request fails or is rejected. An already clear
flag is not written again, avoiding unnecessary NVM writes. Session-state
checks remain mandatory independently of this flag.

The input data is the RLP encoded transaction streamed to the device in 255 bytes maximum data chunks. The device parses and hashes the transaction incrementally as the chunks arrive, so there is no fixed maximum transaction size (only a 64 KiB sanity cap applies).

As the signature size exceeds maximum APDU response length, responses will be chunked with max size of 258 bytes each. The main app should request each chunk manually with index from 0-17, where the first chunk will be automatically returned after the last transaction data is sent and the signature is computed.

#### Coding

##### `Command`

| CLA | INS  | P1                   | P2                               | Lc       |
| --- | ---  | ---                  | ---                              | ---      |
| E0  | 06   | 00 : first data (BIP32 path) | 00 | variable |
| E0  | 06   | 01 : more tx data | 00 | variable |
| E0  | 06   | 02 : last tx data | 00 | variable |
| E0  | 06   | 02 : retrieve signature chunk | 01..11 (hex, chunks 1..17) | 00 |

##### `Input data (first transaction data block)`

| Description                                                      | Length |
| ---                                                              | ---    |
| Number of BIP 32 derivations to perform (always 5)               | 1      |
| Purpose (`0x8000002C`)                                           | 4      |
| Coin type (`0x800000EE`)                                         | 4      |
| Account                                                          | 4      |
| Change                                                           | 4      |
| Address                                                          | 4      |

##### `Input data (other transaction data block)`

| Description                                          | Length   |
| ---                                                  | ---      |
| Transaction chunk                                    | variable |

##### `Input data (request more signature chunk)`

None

##### `Output data`

| Description                                          | Length   |
| ---                                                  | ---      |
| Signature                                            | variable |

### GET APP VERSION

#### Description

This command returns QRL v2.0 application version

#### Coding

##### `Command`

| CLA | INS | P1  | P2  | Lc   |
| --- | --- | --- | --- | ---  |
| E0  | 03  | 00  | 00  | 00   |

##### `Input data`

None

##### `Output data`

| Description                       | Length |
| ---                               | ---    |
| Application major version         | 1      |
| Application minor version         | 1      |
| Application patch version         | 1      |

### GET APP NAME

#### Description

This command returns QRL v2.0 application name

#### Coding

##### `Command`

| CLA | INS | P1  | P2  | Lc   |
| --- | --- | --- | --- | ---  |
| E0  | 04  | 00  | 00  | 00   |

##### `Input data`

None

##### `Output data`

| Description           | Length   |
| ---                   | ---      |
| Application name      | variable |

### SIGN PERSONAL MESSAGE

`CLA=E0`, `INS=08` signs a reviewed QRL personal message using ML-DSA-87.
It is separate from transaction signing and does not require blind signing.

1. `P1=00, P2=00`: BIP32 path in the same format as SIGN_TX, followed by the
   unsigned 4-byte big-endian message length. No text in this first command.
2. `P1=01, P2=00`: nonempty intermediate text chunks (up to 255 bytes).
3. `P1=02, P2=00`: the final text chunk. For an empty message send an empty
   final chunk. The device reviews only after exactly the declared length arrives.
4. After user approval the response contains signature chunk 0. Retrieve chunks
   1 through 17 with `P1=02, P2=01..11` (hex), with empty command data, using
   **INS=08**, not SIGN_TX. The complete signature is 4627 bytes.

Version 1 supports up to 1024 raw bytes of printable ASCII (`20..7E`) and at
most 32 LF bytes (`0A`). Non-ASCII UTF-8, NUL, tabs, CR and other controls are
rejected with `6A80`; there is no binary or hash-only signing fallback. Bytes
are neither normalized nor interpreted as hexadecimal text. The empty message
has a labeled empty preview and length zero. Existing app BIP32 policy applies.

The signed digest is the format used by go-qrl `accounts.TextHash` and
web3-qrl-accounts `hashMessage`:

```
Keccak256(0x19 || ASCII("QRL Signed Message:\n") || ASCII(decimal_byte_length) || raw_message)
```

The prefix includes a real LF after the colon, with no NUL or delimiter after
the decimal length. ML-DSA uses the existing 8-byte context
`5a4f4e4401010000` (`ZOND`, context version 1, descriptor `010000`). Neither
Ethereum's prefix, a raw message hash, nor a host-supplied digest is accepted.
For hex-looking text, pass its encoded bytes to web3's `hashMessage` to avoid
that API's automatic hex decoding. For example literal ASCII `0x1234` should
be checked with `hashMessage("0x307831323334")`.

Review shows the derived account, exact byte count and the complete message.
All models receive numbered fragments sized with NBGL font and layout metrics, with
word wrapping. Each fragment fits a normal review page without an optional More
view. Spaces and LF bytes are preserved across fragment boundaries. The final
action is Sign message on all four models.
Text is erased after approval, rejection or abort. Fetching a signature requires
the approved message session; new messages, transaction starts and address
derivation invalidate previous exports. Wrong lengths/oversize return `6A87`,
wrong parameters `6A86`, wrong session `B007`, user rejection `6985`.

Manual Speculos example (no blockchain connection):

```sh
tests/venv/bin/python examples/personal_message.py --url http://127.0.0.1:5003
```

Use `--message`, `--message-file`, `--dry-run`, or `--output /tmp/message.json`.
The JSON output contains public verification data only. Wallets must integrate
this APDU sequence and verify signatures against the QRL message digest.

### SIGN TYPED DATA — QRL Typed Structured Data v1

`CLA=E0`, `INS=0C` signs structured data compatible with the local go-qrl
`signer/core/apitypes.TypedDataAndHash` format. It is an independent signing
session and does not require blind signing. The host supplies definitions and
values, never a trusted hash or a separate display description.

#### APDU sequence

1. `P1=00, P2=00`: canonical QRL BIP32 path followed by a four-byte big-endian
   payload length. The first command contains no payload bytes.
2. `P1=01, P2=00`: nonempty intermediate payload fragments, up to 255 bytes each.
3. `P1=02, P2=00`: nonempty final fragment. The device requires exactly the
   declared length, validates all definitions/values, computes the hash, and
   starts review. No signature is returned before user approval.
4. Approval returns signature fragment 0. Request fragments 1 through 17 using
   `INS=0C, P1=02, P2=01..11` (hex) and empty command data. The complete
   ML-DSA-87 signature is 4627 bytes, with the existing context `5a4f4e4401010000`.

Signature export is restricted to the approved typed-data session. Starting a
new message/transaction or deriving an address invalidates the previous session.
Malformed data aborts the session; there is no blind or hash-only fallback.
Typed-data payloads and review text are staged temporarily in NVM to preserve
the ML-DSA stack budget. Raw payloads are erased after parsing; review data is
erased on approval, rejection, abort, or a replacement signing/address request. An active marker is
cleared last so interrupted erasure is retried on the next app startup. NBGL
descriptors are staged in the same temporary area and erased with the review. Invalid syntax/unsupported profiles return `6A80`; transport lengths
return `6A87`, parameters `6A86`, and invalid session state `B007`.

#### Payload, version 1

All lengths below count bytes, not characters. All multibyte wire integers are
big-endian. The entire payload is capped at 4096 bytes.

```
version:             u8 = 1
type_count:          u8
primary_type_index:  u8 (zero-based position in the definitions below)
repeat type_count times:
    type_name:       u8 length + ASCII identifier
    field_count:     u8
    repeat field_count times, in declared order:
        field_name:  u8 length + ASCII identifier
        field_type:  u8 length + ASCII type name (optionally suffixed with [])
domain_values:       values of QRLTypedDataDomain, in schema order
message_values:      values of primary_type_index, in schema order
```

The schema must contain `QRLTypedDataDomain` and a separate primary type.
Type names match `[A-Za-z][A-Za-z0-9_]*`; field names match
`[A-Za-z_][A-Za-z0-9_]*`. Both are limited to 24 bytes;
duplicate types/fields, primitive-name shadowing, unknown references and cycles
are rejected. Definitions may be transmitted in any order; dependency names
are sorted when calculating each type hash.

The domain accepts a nonempty ordered subset of `name:string`, `version:string`,
`chainId:uint256`, `verifyingContract:address`, and `salt:bytes32` in that order.
Empty domain name/version values are rejected, matching go-qrl's omission rules.
Missing chain ID or verifying contract is explicitly shown as `Not specified`.

| Value type | Wire representation |
| --- | --- |
| `address` | Exactly 64 QRL address bytes |
| `bool` | One byte, `00` or `01` |
| `uint`, `uintN` | One unsigned 64-byte integer; it must fit the declared width |
| `int`, `intN` | One signed 64-byte two's-complement integer with canonical sign extension |
| `bytesN` | Exactly N bytes, for N from 1 through 64 |
| `string`, `bytes` | Two-byte length followed by raw value bytes |
| Custom struct | Its field values, recursively in schema order |
| `T[]` | One-byte element count followed by the values of T in order |

Integer widths N are multiples of 8 from 8 through 512. The `int`/`uint`
aliases mean 512 bits. Only one-dimensional dynamic arrays are supported.
Limits: 8 type definitions, 32 fields across the schema, 4 levels of struct
nesting, 8 elements per array, and 256 bytes per dynamic value.
The device chooses a display format separately for each string, including
domain values and individual array elements. Printable ASCII with up to 16
LF bytes is shown as text. For any other input, including non-ASCII UTF-8,
NUL, malformed UTF-8 or extra LF bytes, the device shows the entire value
as lowercase hex with a single `0x` prefix. The field header includes the
original byte count and `hex`. Each fragment is labelled `Hex value N`,
where N matches the field number. The type remains `string`.
The combined prepared review is limited to 4096 bytes and 64 pairs after
device-specific pagination. Exceeding any limit rejects the request rather
than truncating or hiding values.

#### Compatibility requirements for wallets

The device implements a bounded, stricter subset of go-qrl typed data. Wallets
must validate these constraints before requesting a signature:

- Domain fields must follow the canonical order listed above, even though
  other struct fields retain their declared order.
- Encode JSON string values as UTF-8 without normalization. Lengths count
  encoded bytes. The device hashes the exact wire bytes, including any bytes
  after NUL. A literal `0x` in a string remains text. Schema identifiers and
  signed filter labels still follow their ASCII rules.
- An `intN` must be in `[-2^(N-1), 2^(N-1)-1]` and use canonical 64-byte sign
  extension; values outside the signed range are rejected.
- Type graphs must be acyclic and fit four struct levels on every path, including
  shared types and empty arrays. Domain/message roots count as level one;
  an array container adds no level, but a struct element does.

Documents outside these rules or the limits above are rejected with
`SW_TYPED_DATA_INVALID`; they are not signed through a blind-signing fallback.

#### Hashing and review

The device computes `encodeType`/`typeHash`, both struct hashes, then:

```
Keccak256(0x19 || 0x01 || domain_struct_hash || message_struct_hash)
```

Each field in a struct encoding occupies **64 bytes**. Type hashes, hashes of
strings/dynamic bytes, nested struct hashes and array hashes occupy the leftmost
32 bytes of that word, with 32 zero bytes on the right. Addresses occupy the
full word, integers are right-aligned/sign-extended and fixed bytes are
left-aligned. Arrays hash the concatenation of their 64-byte element words.

This is **not Ethereum's 32-byte-word encoding**. In particular, the older local
web3-qrl-abi helper using `EIP712Domain` must not be assumed compatible. Clients
must implement QRL's `QRLTypedDataDomain`/VM64 format. The Go golden vector
`WideValues` hashes to
`054b04b5b0976d8b58cb06fb10c1100af45cf46488d16842897e6b2a81ed6ed3`.

Review displays the signing account and primary type, followed by all domain
and message fields. The device's account row is labelled "Sign with",
distinct from host-defined field names. Full paths, types, array lengths,
exact decimal integers, checksummed QRL addresses, text and hex bytes are
shown in full. The app measures fragments to fit one review page on each device,
without an optional More view or automatic value pagination on Nano.
Empty structs/arrays remain visible;
text/bytes include their byte length. All fragments are regular review pages.
Definitions and domain names originate from the host; review does not attest a
dApp's identity or enforce the permissions described by a message.

#### Token spending permits

A permit is typed data with the effect of a token `approve`: whoever holds the
signature can set the allowance without the owner sending a transaction. The
device clear-signs it like a token approval when all of the following hold:

- the host sent issuer-signed token metadata with `PROVIDE_TOKEN_METADATA`
  (`INS=0A`) after the first `SIGN_TYPED_DATA` command and before any payload
  fragment (see below);
- the schema has exactly two types, and the primary type is exactly
  `Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)`,
  with these names, types and order;
- the domain contains `chainId` and `verifyingContract`, no `salt`, and both
  equal the Chain ID and token contract of the verified metadata.
  If a domain string requires hex display, the device keeps the full generic
  review so that the signer can inspect those bytes.

The review then shows the signing account, the spending limit with the token's
symbol and decimals, the spender, the token contract, the Chain ID, the
deadline and the permit nonce:

| Row | Content |
| --- | --- |
| Sign with | Signing account |
| Token owner | Shown only when `owner` is not the signing account |
| Spending limit | `<symbol> <amount>`; `<symbol> Unlimited` for `2^256 - 1` |
| Spender | `spender` |
| Token contract | `verifyingContract`; the row is titled `Contract` on Nano |
| Chain ID | `chainId` |
| Valid until | `deadline` as `YYYY-MM-DD HH:MM:SS UTC`; `No expiry date` for `2^256 - 1`; any other deadline after 9999-12-31 23:59:59 UTC rejects the permit with `6A80` |
| Permit nonce | `nonce` |

A zero limit is titled as a permit revocation and the maximum as an unlimited
spending permit. The domain's `name` and `version` are part of the signed hash
but are not shown: the token is identified by the issuer-signed symbol and its
contract. The device has no clock, so it cannot tell whether a deadline has
passed. The signed digest is the same as for the generic review.

Any other message, including a `Permit` with different fields, a different
token or network, or one sent without metadata, keeps the generic review above
and shows every raw field. Metadata that fails authentication aborts the
session, as it does for transactions.

#### Manual example

With the typed-data app running in Speculos, use:

```sh
tests/venv/bin/python examples/typed_data.py --url http://127.0.0.1:5003
```

The default example is a `SpendingPermission` for Example DEX. It only produces
an off-chain signature and does not execute an approval or send a transaction.
Use `--sample binary` to review a plain subject and a UTF-8 string containing
NUL. Use `--sample wide` for the Go golden vector, `--json-file document.json` for
custom definitions/values, `--print-example` to print JSON, or `--dry-run` to
calculate the payload/hash without sending. `--output /tmp/typed.json` saves
public signature verification data. The script verifies the signature locally.

### PROVIDE TOKEN METADATA

Accepts one authenticated token descriptor for the current signing session:
a transaction, or typed data carrying a token spending permit (send it after
the first `SIGN_TYPED_DATA` command and before any payload fragment).
For a transaction it must be sent **after** `SIGN_TX/DATA_FIRST` and **before** any transaction bytes:

1. `SIGN_TX`, P1=`00`, P2=`00`: BIP32 path.
2. `PROVIDE_TOKEN_METADATA`, CLA=`E0`, INS=`0A`, P1=`00`, P2=`00`: payload below.
3. Existing `SIGN_TX/DATA_MORE` and `SIGN_TX/DATA_LAST`: unchanged transaction bytes.

| Payload field | Bytes | Encoding |
| --- | --- | --- |
| Version | 1 | `01` |
| Chain ID | 32 | Unsigned big-endian, left-padded with zeros; nonzero |
| Token contract | 64 | Raw QRL address bytes, without textual `Q`; nonzero |
| Decimals | 1 | `0` through `77` |
| Symbol length | 1 | `1` through `12` |
| Symbol | variable | ASCII letters, digits, `.`, `_`, `-`; no NUL/whitespace; never `QRL` in any letter case |
| Signature | 8–72 | DER ECDSA P-256 signature |

Issuers must attest only fungible SQRCTF1-compatible contracts on the specified
network. This payload has no token-standard discriminator: ERC-721 uses the same
`approve(address,uint256)` selector (`095ea7b3`), but the integer is a token ID,
not a spending limit. The device cannot distinguish these semantics from
calldata alone; issuers must not sign these descriptors for NFT contracts.

The issuer signs `SHA256(ASCII("QRL-TOKEN-METADATA-V1") || body)`, where `body`
contains every field from Version through Symbol. There is no NUL separator.
The complete payload fits in one short APDU. A malformed or unauthenticated
descriptor aborts the signing session. It is never accepted as unsigned metadata.

The issuer's uncompressed 65-byte P-256 public key is set at build time:

```sh
make TOKEN_METADATA_PUBLIC_KEY=<130-hex-character-SEC1-public-key>
```

The build requires 130 hex characters starting with `04`, checks that the
coordinates form a valid P-256 point, and rejects the public test key. Validation
uses Python 3's standard library and stops the build on an invalid key.

No production authority is configured by default: the metadata command returns
`6A88` (`SW_TOKEN_METADATA_NO_ISSUER`), while existing native transfers and blind signing remain available.
The issuer must curate tokens, ABI profiles, and stable symbol/decimals bindings.
An issuer backend and wallet integration must provide signed QRL descriptors;
Ethereum's existing 20-byte token metadata is not compatible with this payload.
This release uses classical ECDSA for metadata authentication; QRL transaction
signatures remain ML-DSA-87. A post-quantum metadata authority would require a
versioned extension of this format and its verification implementation.

For emulator tests only:

```sh
make DEBUG=1 TOKEN_METADATA_TEST_KEY=1
pytest --device nanosp --token-metadata-test-key tests/test_token_transfer_cmd.py
```

The test issuer uses the publicly known P-256 scalar `1`, requires `DEBUG=1`, and
displays `TEST token transfer` during review. The same key is rejected when
provided as a production key. Never deploy the test-authority build for funds.
Positive metadata tests skip only when the app reports no configured issuer.
With `--token-metadata-test-key`, this response fails the test instead; invalid
signatures always fail fixture setup. Negative authentication tests still run. Tests use synthetic contracts, not a
claim that a real token has been approved or deployed on a particular network.

#### Supported clear-signed calls

`transfer(address,uint256)` and `approve(address,uint256)` are decoded:

- Selector: `a9059cbb` for transfer, `095ea7b3` for approve (4 bytes).
- Recipient or spender: one 64-byte QRVM ABI word; approve requires a nonzero spender.
- Amount: one 64-byte word, with the upper 32 bytes zero (`uint256`).
- Exact calldata length: 132 bytes; no additional bytes. The RLP parser retains
  the first 256 calldata bytes for operation decoders and records the full length;
  larger payloads continue to be streamed and hashed. This storage limit does not
  broaden the supported clear-signing profile.
- Token contract and full Chain ID must match the verified descriptor.
- Native QRL value must be zero; access list must be empty.

The screen shows the sending account, token amount/symbol, actual token
recipient, token contract, Chain ID, and maximum fees in QRL, plus optional nonce
and transaction hash. The token contract row is titled `Token contract`, or
`Contract` on Nano, where the longer title does not fit. The signature covers the original complete transaction,
including calldata. Recognition does not simulate execution or guarantee a
successful transfer or the amount ultimately credited by a custom token.

Approvals have a separate review: Owner, Spending limit, Spender, Token contract,
Chain ID and QRL fees, plus optional nonce and transaction hash. A zero limit
is presented as revocation in the review. Exactly `2^256 - 1` is displayed as
`<symbol> Unlimited` with an explicit unlimited-spending confirmation on all
four supported models, including Nano S+ and Nano X; smaller
values always retain their exact numeric limit. Approval sets the new allowance
and does not transfer tokens. The device neither queries the current allowance
nor guarantees execution. Issuers must only attest fungible SQRCTF1-compatible
contracts; the approve selector alone also exists in other token standards.

Zero-address policy: token transfers retain the existing literal-recipient review,
including a zero recipient, to preserve transfer compatibility. This is not a
claim that the call succeeds, and the review does not infer a burn: standard
SQRCTF1 contracts revert such transfers. Approvals use a stricter supported profile
and require a nonzero spender; a zero spender is not a revoke-all instruction.
Revocation is `approve(nonzero_spender, 0)`. This approval feature does not
change the established transfer policy or simulate contract execution.

Other calls, mismatching descriptors, noncanonical token arguments, native
value, or nonempty access lists follow the existing blind-signing policy; with
blind signing disabled they are rejected. `transferFrom`, NFT calls,
routers, and general ABI decoding are outside this version's supported profile.

Descriptors exist only in RAM for one signing session. `DATA_FIRST`, address
requests, and aborted sessions invalidate them; none are persisted to NVM or
reused automatically. Signature chunks additionally require an approved session.

See `tests/application_client/token_metadata.py` for payload generation and
`examples/token_call.py` for an interactive Speculos example.

For manual approval review (no transaction is broadcast):

```sh
tests/venv/bin/python examples/token_call.py --test-key --operation approve --units 25000000
tests/venv/bin/python examples/token_call.py --test-key --operation approve --units 0
tests/venv/bin/python examples/token_call.py --test-key --operation approve --unlimited
```

Use `--url` for the emulator API endpoint and `--spender Q...` to change the
authorized spender. The metadata APDU and session ordering remain unchanged.

## Status Words

The following standard Status Words are returned for all APDUs.

| SW       | SW name                     | Description                                           |
| ---      | ---                         | ---                                                   |
|   6985   | SW_DENY                     | Rejected by user                                      |
|   6A80   | SW_MESSAGE_INVALID          | Personal message contains unsupported text            |
|   6A80   | SW_TYPED_DATA_INVALID       | Typed-data schema, value or review budget is invalid   |
|   6982   | SW_TOKEN_METADATA_UNTRUSTED  | Token metadata authentication failed                   |
|   6A80   | SW_TOKEN_METADATA_INVALID   | Malformed or unsupported token descriptor              |
|   6A86   | SW_WRONG_P1P2               | Either P1 or P2 is incorrect                          |
|   6A87   | SW_WRONG_DATA_LENGTH        | Lc or minimum APDU length is incorrect                |
|   6A88   | SW_TOKEN_METADATA_NO_ISSUER | No token metadata authority configured                |
|   6D00   | SW_INS_NOT_SUPPORTED        | No command exists with INS                            |
|   6E00   | SW_CLA_NOT_SUPPORTED        | Bad CLA used for this application                     |
|   B000   | SW_WRONG_RESPONSE_LENGTH    | Wrong response length (buffer size problem)           |
|   B001   | SW_DISPLAY_BIP32_PATH_FAIL  | BIP32 path conversion to string failed                |
|   B002   | SW_DISPLAY_ADDRESS_FAIL     | Address conversion to string failed                   |
|   B003   | SW_DISPLAY_AMOUNT_FAIL      | Amount conversion to string failed                    |
|   B005   | SW_TX_PARSING_FAIL          | Failed to parse raw transaction                       |
|   B006   | SW_TX_HASH_FAIL             | Failed to compute hash digest of raw transaction      |
|   B007   | SW_BAD_STATE                | Security issue with bad state                         |
|   B008   | SW_SIGNATURE_FAIL           | Transaction or personal-message signing failed        |
|   9000   | OK                          | Success                                               |

## Authenticated typed-data formatting

`PROVIDE_TYPED_FILTER` (`CLA E0`, `INS 13`, `P1=P2=00`) accepts at most four
individually signed field-format records before any typed-message payload byte.
The profile supports signed labels, authenticated token amounts and UTC dates
while retaining every domain/message field in mandatory review. The schema and
complete domain are hashed on-device and bound to the records. Failed supplied
formats abort; when no records are supplied, the existing generic/Permit flow remains.
A `DATETIME` field shows `Unlimited` for the exact maximum of its declared
unsigned type. Any other timestamp after 9999-12-31 23:59:59 UTC returns `6A99`.
See [TYPED_DATA_FILTERS.md](doc/TYPED_DATA_FILTERS.md) for wire format, authentication,
limits, error codes, build configuration and planned follow-up features.
