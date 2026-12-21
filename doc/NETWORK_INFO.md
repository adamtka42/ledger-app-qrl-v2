# Signed network descriptions V1

A wallet can describe an additional network that already uses the supported QRL
transaction format, signature scheme and 18-decimal native currency. The device
uses the name and symbol for display only. It never connects to an RPC endpoint.
Icons and alternative decimal scales are outside V1.

## Wallet flow

1. Obtain a binary description signed by the configured network issuer.
2. Before starting `SIGN_TX`, send one short APDU `E0 30 00 00 Lc` with that
   description. Wait for `9000`. On error, stop if the wallet requires a
   verified network label. See the [status words](../APP_SPECIFICATION.md#status-words).
3. Sign the usual transaction. The app compares all 256 bits of its chain ID to
   the description. For example, a match can show `Devnet (3151908)` and
   `DEV 1`. The same symbol appears on the priority fee and maximum fee.
   The signed transaction bytes and blind signing rules stay unchanged.
4. Further transactions can reuse the same record. A valid upload replaces the
   single record in RAM. Invalid uploads leave it intact. Closing the app clears
   the record. A different chain ID uses the built-in table or the bare numeric
   ID and the default `QRL` symbol.

The device trusts the issuer to associate a chain ID with the correct network
and symbol. The ID is always visible. V1 has no expiry or revocation mechanism.
Previously signed descriptions can be replayed. Issuers should use stable,
unambiguous names and avoid reassigning chain IDs.

## Wire format

| Field | Bytes | Encoding |
| --- | --- | --- |
| Version | 1 | `01` |
| Chain ID | 32 | Nonzero unsigned big-endian integer, left-padded with zeros |
| Name length | 1 | 1–16 |
| Name | variable | ASCII letters, digits and single internal spaces, starting with a letter |
| Symbol length | 1 | 1–8 |
| Symbol | variable | Uppercase ASCII letters and digits, starting with a letter |
| Signature | 8–72 | One DER-encoded ECDSA P-256 signature |

The signed body covers every field before the signature, including the version
and both lengths. The digest is `SHA256(ASCII("QRL-NETWORK-INFO-V1") || body)`.
Strings have no terminating NUL. The APDU header is excluded. Built-in chain IDs are reserved.
The device also rejects `Mainnet`, `Testnet` or `BetaNet` as a whole word anywhere
in a name, ignoring ASCII case. A word boundary is the start or end of the name
or any non-letter, including a digit. For example, `Mainnet2` and `QRL Testnet`
are reserved, while `Testnets` and `Mainnetwork` are allowed.

## Build and test

The default build has no issuer and returns `6A9C` for a well-formed record.
For deployment set `NETWORK_INFO_PUBLIC_KEY` to an uncompressed SEC1 P-256
public key (130 hex characters starting with `04`). The build validates the
point. Keep the private key with the issuer. Use a clean build when changing keys.

For Speculos only, use the public test key with private scalar 1. This requires
`DEBUG=1` and labels matches as `TEST network`. Run these commands in the Ledger
development container from the repository root.

```sh
export BOLOS_SDK="$FLEX_SDK"
make -j4 DEBUG=1 NETWORK_INFO_TEST_KEY=1
(cd tests && /opt/venv/bin/pytest --device flex --network-info-test-key test_network_info_cmd.py)
```

For manual review, start Speculos and run the example from another terminal
with access to its API. The example verifies the signature locally and does
not broadcast the transaction.

```sh
speculos --model flex --display headless --api-port 5003 build/flex/bin/app.elf
# In another terminal with the test dependencies installed
python3 examples/network_info.py --test-key --url http://127.0.0.1:5003
```
