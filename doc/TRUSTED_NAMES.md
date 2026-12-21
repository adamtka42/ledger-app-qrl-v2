# Issuer-authenticated QNS names V1

The app can display an issuer-authenticated `.qrl` name alongside the full
recipient or spender address. This is separate from personal contacts:
`REGISTER_CONTACT` / `PROVIDE_CONTACT` retain their user-approved HMAC protocol.
Only one personal contact or QNS name can annotate a transaction. Personal-contact
commands reject the reserved `.qrl` suffix case-insensitively, including legacy
HMAC receipts. Such names must use the issuer-authenticated flow below.

The device verifies a signature and the binding to the reviewed address/network.
It does not query QRNS, prove domain ownership, or execute a blockchain light
client. The issuer is responsible for resolving the correct QRNS registry and
current address for the requested network. A dishonest or compromised issuer can
attest a false mapping. This V1 uses a compiled P-256 public key rather than
Ledger PKI certificates; runtime key enrollment and certificate rotation are not
implemented. Updating the authority requires an app rebuild/update.

## Build configuration

Production:

```sh
make QNS_NAME_PUBLIC_KEY=04<x><y>
```

The 130 hex characters must encode a finite uncompressed SEC1 P-256 point. The
Makefile validates it using the same validator as token metadata and passes bytes
to C. No private issuer key belongs in firmware. The QNS authority is configured
independently of `TOKEN_METADATA_PUBLIC_KEY`; domain separation also prevents
reuse of token metadata signatures as name attestations.

Without a QNS authority, `GET_NAME_CHALLENGE` returns `6A95` and cancels the request.
Personal contacts, ordinary transactions and the existing blind-signing policy
still work. A supplied attestation is never silently ignored or downgraded.

For emulator tests only:

```sh
make DEBUG=1 TOKEN_METADATA_TEST_KEY=1 QNS_NAME_TEST_KEY=1
```

The public test authority uses private scalar 1. Release builds reject that
option, and the same public point cannot be supplied as a production key. Its
transaction review row says `TEST QNS to` or `TEST QNS spender`. With a production
key the labels are `To QNS name` and `Spender QNS name`.

## APDU flow

Both commands use CLA `E0` and P1=P2=`00`.

1. Send `SIGN_TX` / DATA_FIRST with the signing BIP32 path.
2. Send `GET_NAME_CHALLENGE`, INS `11`, with no data. It returns 32 random bytes.
3. Obtain an issuer signature over the body below, including that challenge.
4. Send `PROVIDE_TRUSTED_NAME`, INS `12`, with body followed by the DER signature.
5. Send the transaction bytes and perform the ordinary transaction review.

Optional token metadata may be supplied before or after steps 2–4, before any
transaction byte. The challenge is issued only once in a receiving session and
only when no contact/name is already authenticated. Personal contacts cannot
replace a pending challenge or an accepted name. Transaction data cannot start
while the challenge is pending; the caller must supply the attestation or start a
new request. A signature/challenge/format/order error cancels the signing session
and signature-export authorization.

On successful authentication the challenge is erased. The name remains only for
the transaction session. A new session generates a new challenge, so replaying an
old attestation fails. This binds the response to a live request, not to a
particular blockchain block; correctness and freshness of QRNS lookup remain the
issuer's responsibility. No device wall clock or timestamp expiry is assumed.

## Signed body

| Offset | Length | Field |
| --- | --- | --- |
| 0 | 1 | Version `01` |
| 1 | 32 | Nonzero uint256 Chain ID, big endian |
| 33 | 64 | Raw QRL address |
| 97 | 1 | Name byte length N |
| 98 | N | Lowercase ASCII QNS name, including `.qrl` |
| 98+N | 32 | Exact session challenge returned by INS `11` |
| 130+N | 8–72 | DER ECDSA P-256 signature |

The issuer signs `SHA256("QRL-TRUSTED-NAME-V1" || body)`; the domain has no NUL
terminator. The body ends after the challenge and excludes the signature. The
entire request fits in one short APDU.

V1 accepts 5–24 bytes: nonempty dot-separated labels of lowercase `a-z`, `0-9`,
and internal hyphens, ending in `.qrl`. Leading/trailing hyphens, empty labels,
spaces, underscores, uppercase, Unicode, NUL and trailing bytes are rejected.
This is an explicitly limited display profile, not full QRNS normalization.
The host must normalize before requesting the attestation; firmware does not
silently rewrite names or signed bytes.

The name is matched to the full network and actual reviewed recipient/spender,
using the same target selection as personal contacts. Token transferFrom matches
its recipient rather than owner or operator. For blind calls it denotes the
outer contract. Contract creation and decoded profiles without explicit name
support reject the supplied name. A QNS name never bypasses blind signing and is
not included in, or substituted into, the signed transaction bytes.

| Status | Meaning |
| --- | --- |
| `6A93` | Malformed name, body or DER signature framing |
| `6A94` | Invalid issuer signature or wrong session challenge |
| `6A95` | No QNS issuer configured |
| `6A92` | Verified name does not match reviewed network/target |
| `B00A` | Random challenge generation failed |
| `B007` | Wrong state/order, duplicate challenge/name or conflicting contact |
| `6A86` | Invalid P1/P2 |
| `6A87` | Challenge command has unexpected data |

## Testing

Unit tests use the existing CMake/CTest commands in `unit-tests/README.md`.
Functional tests require a matching build and use:

```sh
cd tests
pytest --device flex --token-metadata-test-key --qns-name-test-key
```

With Speculos already running and accessible at port 5003:

```sh
tests/venv/bin/python examples/trusted_name.py --test-key \
  --name alice.qrl --url http://127.0.0.1:5003
```

The example signs a local synthetic mapping and verifies the returned ML-DSA
transaction signature. It performs no QRNS lookup and no broadcast. For an
independently configured development authority, replace `--test-key` with
`--issuer-key /path/to/issuer.pem`. The script is a manual integration example,
not a production signing service.
