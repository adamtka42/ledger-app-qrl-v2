#!/usr/bin/env python3
"""Review a synthetic SpendingPermission with authenticated labels, token amounts and dates.

For --test-key: DEBUG=1 TOKEN_METADATA_TEST_KEY=1 TYPED_FILTER_TEST_KEY=1.
No node connection or broadcast. Private issuer keys remain on the host.
"""
import argparse
import json
from pathlib import Path
import sys
import urllib.request
from Crypto.Hash import SHA256
from Crypto.PublicKey import ECC
from Crypto.Signature import DSS
from dilithium_py.ml_dsa import ML_DSA_87
from ragger.bip import pack_derivation_path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests"))
from application_client.typed_data import PATH, permission_example, encode_typed_data, typed_data_hash
from application_client.typed_filters import Format, filter_body, sign_filter
from application_client.token_metadata import DOMAIN as TOKEN_DOMAIN, metadata_body
from application_client.transaction_helpers import SIGNING_CONTEXT


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    issuer = parser.add_mutually_exclusive_group(required=True)
    issuer.add_argument("--test-key", action="store_true", help="Use the public emulator authority")
    issuer.add_argument("--issuer-key", type=Path, help="Filter authority private P-256 PEM")
    parser.add_argument("--token-issuer-key", type=Path, help="Token metadata authority, if different")
    parser.add_argument("--url", default="http://127.0.0.1:5003")
    parser.add_argument("--amount", type=int, default=25_000_000)
    parser.add_argument("--timestamp", type=int, default=1_800_000_000)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    key = ECC.construct(curve="P-256", d=1) if args.test_key else ECC.import_key(args.issuer_key.read_bytes())
    token_key = ECC.import_key(args.token_issuer_key.read_bytes()) if args.token_issuer_key else key
    if not token_key.has_private() or token_key.curve != "NIST P-256":
        raise ValueError("Expected a private P-256 token issuer key")
    doc = permission_example()
    doc["message"]["limit"] = args.amount
    doc["message"]["validUntil"] = args.timestamp
    payload = encode_typed_data(doc)
    digest = typed_data_hash(doc)
    filters = [sign_filter(filter_body(doc, field, kind, label), key) for field, kind, label in (
        ("spender", Format.RAW, "Authorized spender"),
        ("limit", Format.AMOUNT, "Spending limit"),
        ("validUntil", Format.DATETIME, "Valid until"))]
    body = metadata_body(1, b"\x22" * 64, "TKN", 6)
    metadata = body + DSS.new(token_key, "deterministic-rfc6979", encoding="der").sign(SHA256.new(TOKEN_DOMAIN + body))
    print(f"Raw limit: {args.amount}; token TKN has 6 decimals; timestamp: {args.timestamp}")
    print(f"Payload: {len(payload)} bytes; signed formats: {[len(record) for record in filters]}")
    print(f"Typed-data hash: {digest.hex()}")
    if args.dry_run:
        print("No requests sent.")
        return

    def exchange(ins, p1=0, p2=0, data=b""):
        apdu = bytes([0xe0, ins, p1, p2, len(data)]) + data
        request = urllib.request.Request(args.url.rstrip("/") + "/apdu",
            data=json.dumps({"data": apdu.hex(), "tick_timeout": 0}).encode(),
            headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(request, timeout=600) as response:
            reply = bytes.fromhex(json.load(response)["data"])
        if len(reply) < 2 or reply[-2:] != b"\x90\0":
            raise RuntimeError(f"APDU rejected: {reply[-2:].hex()}; check build, issuers, records and user decision")
        return reply[:-2]

    path = pack_derivation_path(PATH)
    exchange(5, data=path)
    public_key = b"".join(exchange(5, p2=i) for i in range(1, 12))[:2592]
    exchange(0x0c, data=path + len(payload).to_bytes(4, "big"))
    exchange(0x0a, data=metadata)
    for record in filters:
        exchange(0x13, data=record)
    chunks = [payload[i:i + 255] for i in range(0, len(payload), 255)]
    for chunk in chunks[:-1]:
        exchange(0x0c, p1=1, data=chunk)
    print("Review every domain/message field and its formatted value, then approve or reject.", flush=True)
    signature = exchange(0x0c, p1=2, data=chunks[-1])
    signature += b"".join(exchange(0x0c, p1=2, p2=i) for i in range(1, 18))
    if len(signature) != 4627 or not ML_DSA_87.verify(public_key, digest, signature, ctx=SIGNING_CONTEXT):
        raise RuntimeError("ML-DSA-87 typed-data signature verification failed")
    print("Verified ML-DSA-87 signature. Nothing was broadcast.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError) as exc:
        sys.exit(str(exc))
