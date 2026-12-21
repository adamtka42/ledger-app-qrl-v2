# User-approved contacts V1

The app can display a previously approved name alongside the full address in a
transaction review. Registration requires confirmation on the device. The wallet
stores the contact body and its 32-byte HMAC receipt, and supplies them for each
transaction that should show the name. The app keeps at most one contact in the
current transaction session; it stores no contact database in flash.

This is a personal label approved by the user, not a claim verified by ENS,
Ledger PKI, a blockchain name registry or an external issuer. It does not prove
that the contact owns the address. Issuer-authenticated `.qrl` names use a separate
flow documented in [TRUSTED_NAMES.md](TRUSTED_NAMES.md). No issuer key or feature build flag is needed
for personal contacts.

## Relationship to the Ledger SDK address book

The Ledger SDK also includes `app_features/address_book`, enabled by
`ENABLE_ADDRESS_BOOK = 1` and used by the Ethereum app. This QRL V1 implementation
currently uses its own APDUs, body format and receipt. The SDK family enumeration
has no QRL entry, its Ethereum Chain ID is uint64 rather than uint256, and its
larger input/chunk buffers need a separate memory-budget assessment for Nano X.
The QRL 64-byte address fits the SDK identifier size limit.

Compatibility with that SDK protocol remains a pre-release design decision;
using its UI wording does not imply wire compatibility. These UI/review changes
do not change the QRL body, HMAC key derivation or existing receipt values.

## Wire protocol

Both commands use `CLA=E0`, `P1=P2=00` and a single short APDU.

| INS | Command | Request | Successful response |
| --- | --- | --- | --- |
| `0F` | `REGISTER_CONTACT` | Canonical contact body | 32-byte proof, only after approval |
| `10` | `PROVIDE_CONTACT` | Body followed by 32-byte proof | Empty data, `9000` |

Contact body:

| Offset | Length | Field |
| --- | --- | --- |
| 0 | 1 | Version `01` |
| 1 | 32 | Nonzero uint256 Chain ID, big endian, left-padded with zeros |
| 33 | 64 | Raw QRL address, without `Q` or hex encoding |
| 97 | 1 | Name length, 1–24 bytes |
| 98 | Name length | ASCII name |

Names accept ASCII letters, digits, spaces, `.`, `_` and `-`. The first and last
characters must be alphanumeric. NUL, line breaks, control characters, Unicode,
extra bytes and noncanonical lengths are rejected. The suffix `.qrl` is reserved for
issuer-authenticated QNS names, case-insensitively: `binance.qrl`, `Binance.QRL`
and subdomains such as `sub.alice.qrl` are rejected by both personal-contact
commands with `6A90`. This also rejects old HMAC receipts with that suffix, even
if their proof is cryptographically valid. Other names and their receipts retain
the same encoding and authentication. Labels such as `QRL`, `binance.qrl.wallet`
and `binance.qrlx` remain allowed. The shared body codec continues to accept
`.qrl` because it also encodes QNS attestations; the restriction is enforced in
the personal-contact handlers before display or HMAC computation. The reservation
also applies when no QNS issuer is configured. Maximum body/provision sizes are
122/154 bytes. The device also checks lengths; Python helpers are conveniences,
not a security boundary.

### Register

1. Send `REGISTER_CONTACT` with the body. This starts a new request and cancels
   any previous signing/export session, including on malformed registration.
2. Review Name, the complete checksummed Address, and the full decimal Chain ID.
3. Review `Trust contact`, then select `Confirm` or `Cancel` on touch devices.
   On Nano, confirm the `Trust contact` page with both buttons. Registration by
   itself moves no funds.
4. On approval the app derives a secret using the existing allowed QRL prefix,
   with the fully hardened path `m/44'/238'/0'/0'/0'`. The public address/signing
   path validator does not permit that path. Its first 32 private bytes key
   `HMAC-SHA256("QRL-CONTACT-PROOF-V1" || body)`. Secret material and temporary
   authentication buffers are erased on success and failure; SDK HMAC also
   erases its working context.
5. Store the exact body and proof in the wallet. The device returns only the
   proof, not a private key. A rejection returns `6985` without deriving a proof.

Proofs are deterministic and bound to the wallet seed, not to one signing
account. Restoring the same seed/passphrase can reuse them; a different seed or
passphrase cannot. The domain, version, complete network, address and exact name
are authenticated. No host-supplied verification key is accepted.

### Use with a transaction

1. Start `SIGN_TX` with its BIP32 path as usual.
2. Supply optional token metadata and one `PROVIDE_CONTACT`, in either order,
   before sending any transaction bytes.
3. The device parses and authenticates the receipt. It accepts at most one
   contact; duplicates and out-of-order commands abort the signing session.
4. Send the transaction normally. After parsing, the app binds the contact to
   the full Chain ID and the address displayed as `To` or `Spender`:
   - native transfers: outer transaction recipient;
   - clear-signed token transfer/transferFrom: decoded recipient;
   - clear-signed token approve/revoke: decoded spender;
   - blind-signed contract calls: outer contract address, not an asserted calldata
     recipient. A name does not remove a blind-signing warning or requirement.
5. A mismatch aborts; the app never silently discards a supplied contact.
6. Review the existing full address and the additional `To contact` or `Spender contact` row. Approval
   still requires the normal transaction confirmation. The receipt is not part
   of the signed transaction, and all original transaction bytes remain signed.

Contract creation has no recipient and cannot use a contact. There is no lookup
by name alone and no contact replacement during a review. Starting a new request,
rejecting or failing clears the session cache. Finishing signature export does
not authorize reuse in a new signing session. The
normal review layout is unchanged if no receipt is supplied. TransferFrom with
contact, nonce and transaction hash uses all 12 review pairs; bounds remain guarded.

| Status | Meaning |
| --- | --- |
| `6A90` | Invalid contact format, network or name |
| `6A91` | HMAC does not authenticate on this seed |
| `6A92` | Authenticated contact does not match the reviewed target/network |
| `B009` | Contact key derivation or HMAC computation failed |
| `B007` | Wrong request state/order, or duplicate contact |
| `6A86` | Invalid P1/P2 |
| `6985` | User rejected registration, or ordinary signing policy denied a transaction |

## Lifetime and limits

The V1 receipt records a previous approval. It has no expiry, revocation list,
on-device rename/delete function or uniqueness guarantee for names. Deleting or
renaming an entry in the wallet does not invalidate copies of an older receipt.
Editing any part of a receipt requires a new device approval. Previously approved
receipts remain valid for the same seed while their personal-contact names remain
permitted; the reserved `.qrl` suffix is rejected even for older receipts.
Always preserve and display the full address; this is not a fresh identity attestation or automatic spending
permission. A complete address-book lifecycle can add explicit revocation later.

Contacts are supported for native transfers, clear-signed token operations and
blind-signed calls using the outer contract address. A new decoded profile must
explicitly choose its review address/role and enable contact support. Until that
integration exists, a supplied contact is rejected rather than attached to a
potentially different address.

## Manual Speculos demo

With the emulator API accessible on port 5003, register a test contact:

```sh
tests/venv/bin/python examples/contacts.py register \
  --name Alice --receipt /tmp/qrl-alice-contact.json \
  --url http://127.0.0.1:5003
```

Approve the contact in the emulator's browser interface. The defaults are Chain
ID 1 and `Q` followed by 128 `1` digits. Then review a native payment:

```sh
tests/venv/bin/python examples/contacts.py send \
  --receipt /tmp/qrl-alice-contact.json --url http://127.0.0.1:5003
```

For tokens, build with `DEBUG=1 TOKEN_METADATA_TEST_KEY=1` and use:

```sh
tests/venv/bin/python examples/contacts.py send \
  --receipt /tmp/qrl-alice-contact.json --operation transfer --test-key \
  --url http://127.0.0.1:5003
```

`--operation approve` uses the contact as spender. `--operation transferFrom`
also requires `--owner Q...`. Native `--value` is in planck, token `--units` in
raw units (the demo TKN has six decimals). The demo verifies the ML-DSA signature;
it does not connect to a node or broadcast, so no balance/allowance is checked.

## Tests

```sh
cmake -S unit-tests -B /tmp/qrl-unit
cmake --build /tmp/qrl-unit -j8
ctest --test-dir /tmp/qrl-unit --output-on-failure
cd tests
pytest --device flex --token-metadata-test-key test_contacts_cmd.py
```

Build the chosen device first; token scenarios require the token test issuer.
Registration/native tests also run without it. Existing goldens are compared by
default; `--golden_run` is only for intentionally generating new baselines.
