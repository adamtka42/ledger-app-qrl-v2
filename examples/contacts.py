#!/usr/bin/env python3
"""Register a contact or review a payment in Speculos. No node or broadcast is used."""
import argparse
import json
from pathlib import Path
import sys
import urllib.request

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests"))
from application_client.contacts import contact_body, ContactReceipt
from application_client.transaction import build_transaction_preimage


def raw_address(text):
    value = bytes.fromhex(text[1:] if text.startswith("Q") else text.removeprefix("0x"))
    if len(value) != 64:
        raise ValueError("Expected a 64-byte QRL address")
    return value


def exchange(url, ins, data=b"", *, p1=0, p2=0):
    command = bytes([0xe0, ins, p1, p2, len(data)]) + data
    request = urllib.request.Request(url.rstrip("/") + "/apdu",
                                     data=json.dumps({"data": command.hex(), "tick_timeout": 0}).encode(),
                                     headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=600) as response:
        reply = bytes.fromhex(json.load(response)["data"])
    if len(reply) < 2 or reply[-2:] != b"\x90\x00":
        status = reply[-2:].hex()
        reasons = {"6a90": "Invalid contact format", "6a91": "Contact proof authentication failed",
                   "6a92": "Contact target/network mismatch", "b009": "Contact authentication error",
                   "6985": "Rejected or blind signing required", "6a88": "No token issuer configured",
                   "6901": "The app is busy; finish the current review first",
                   "6a93": "Invalid QNS attestation format",
                   "6a94": "QNS issuer signature or session challenge mismatch",
                   "6a95": "No QNS issuer configured; use QNS_NAME_PUBLIC_KEY or DEBUG=1 QNS_NAME_TEST_KEY=1",
                   "b00a": "Failed to generate the QNS session challenge"}
        raise RuntimeError(f"APDU {status}: {reasons.get(status, 'Request failed')}")
    return reply[:-2]


def register(args):
    body = contact_body(args.chain_id, raw_address(args.address), args.name)
    print(f"Approve contact {args.name!r} on the device. Check the full address and Chain ID.")
    proof = exchange(args.url, 0x0f, body)
    receipt = ContactReceipt(body, proof)
    receipt.payload()
    args.receipt.write_text(json.dumps({"body": body.hex(), "proof": proof.hex()}, indent=2) + "\n")
    print(f"Receipt saved in {args.receipt}. The Ledger does not store a contact database.")


def send(args):
    from ragger.bip import pack_derivation_path
    from Crypto.Hash import keccak
    from dilithium_py.ml_dsa import ML_DSA_87
    saved = json.loads(args.receipt.read_text())
    receipt = ContactReceipt(bytes.fromhex(saved["body"]), bytes.fromhex(saved["proof"]))
    payload = receipt.payload()
    chain, address = int.from_bytes(receipt.body[1:33], "big"), receipt.body[33:97]
    name = receipt.body[98:].decode("ascii")
    metadata = None
    data, target, value = b"", address, args.value
    if args.operation != "native":
        if not args.test_key:
            raise ValueError("Token demos require --test-key and DEBUG=1 TOKEN_METADATA_TEST_KEY=1")
        from Crypto.Hash import SHA256
        from Crypto.PublicKey import ECC
        from Crypto.Signature import DSS
        from application_client.token_metadata import (
            DOMAIN, metadata_body, transfer_calldata, approval_calldata, transfer_from_calldata)
        target, value = raw_address(args.contract), 0
        if args.operation == "transferFrom":
            if args.owner is None:
                raise ValueError("transferFrom requires --owner")
            data = transfer_from_calldata(args.units, raw_address(args.owner), address)
        else:
            data = (transfer_calldata if args.operation == "transfer" else approval_calldata)(args.units, address)
        body = metadata_body(chain, target, "TKN", 6)
        signature = DSS.new(ECC.construct(curve="P-256", d=1), "deterministic-rfc6979",
                            encoding="der").sign(SHA256.new(DOMAIN + body))
        metadata = body + signature
    tx = build_transaction_preimage(chain_id=chain, nonce=3, gas_tip_cap=0,
                                     gas_fee_cap=2_550_000_000, gas=120_000,
                                     to=target, value=value, data=data)
    path = pack_derivation_path(args.path)
    exchange(args.url, 5, path)
    public_key = b"".join(exchange(args.url, 5, p2=i) for i in range(1, 12))[:2592]
    exchange(args.url, 6, path)
    if metadata is not None:
        exchange(args.url, 0x0a, metadata)
    exchange(args.url, 0x10, payload)
    print(f"Review {args.operation} on the device: contact {name!r}, Chain ID {chain}.")
    print("The full recipient/spender address remains visible. Nothing will be broadcast.")
    response = b""
    for offset in range(0, len(tx), 255):
        chunk = tx[offset:offset + 255]
        response = exchange(args.url, 6, chunk, p1=2 if offset + len(chunk) == len(tx) else 1)
    signature = response + b"".join(exchange(args.url, 6, p1=2, p2=i) for i in range(1, 18))
    digest = keccak.new(digest_bits=256, data=tx).digest()
    if not ML_DSA_87.verify(public_key, digest, signature[:4627], ctx=bytes.fromhex("5a4f4e4401010000")):
        raise RuntimeError("Transaction signature did not verify")
    print("ML-DSA-87 signature verified; no transaction was broadcast.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    registration = commands.add_parser("register", help="Approve a name/address/network and save its proof")
    registration.add_argument("--name", default="Alice")
    registration.add_argument("--address", default="Q" + "11" * 64)
    registration.add_argument("--chain-id", type=int, default=1)
    payment = commands.add_parser("send", help="Review a payment using a previously approved receipt")
    payment.add_argument("--path", default="m/44'/238'/0'/0/0")
    payment.add_argument("--operation", choices=("native", "transfer", "approve", "transferFrom"), default="native")
    payment.add_argument("--value", type=int, default=10**18, help="Native amount in planck")
    payment.add_argument("--units", type=int, default=10_000_000, help="Raw token units; TKN has 6 decimals")
    payment.add_argument("--owner", help="Token owner, required for transferFrom")
    payment.add_argument("--contract", default="Q" + "22" * 64)
    payment.add_argument("--test-key", action="store_true")
    for command in (registration, payment):
        command.add_argument("--url", default="http://127.0.0.1:5003")
        command.add_argument("--receipt", type=Path, required=True)
    args = parser.parse_args()
    try:
        (register if args.command == "register" else send)(args)
    except (KeyError, TypeError, ValueError, OSError, RuntimeError) as exc:
        parser.exit(1, f"{exc}\n")


if __name__ == "__main__":
    main()
