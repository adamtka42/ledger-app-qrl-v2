#!/usr/bin/env python3
"""Review a synthetic setOrder(uint256,uint256,uint8) call with V2 field formats.

For --test-key build DEBUG=1 TOKEN_METADATA_TEST_KEY=1 CONTRACT_DESCRIPTOR_TEST_KEY=1.
No node connection or transaction broadcast is performed.
"""
import argparse
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
import urllib.request
from Crypto.Hash import SHA256, keccak
from Crypto.PublicKey import ECC
from Crypto.Signature import DSS
from dilithium_py.ml_dsa import ML_DSA_87

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests"))
from application_client.contract_calls import Field, FieldKind, TEST_CONTRACT, descriptor_body, sign_descriptor, encode_calldata
from application_client.token_metadata import DOMAIN as TOKEN_DOMAIN, metadata_body
from application_client.transaction import build_transaction_preimage


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    issuer = parser.add_mutually_exclusive_group(required=True)
    issuer.add_argument("--test-key", action="store_true")
    issuer.add_argument("--issuer-key", type=Path, help="Contract issuer private P-256 PEM")
    parser.add_argument("--token-issuer-key", type=Path, help="Separate token issuer PEM, if different")
    parser.add_argument("--url", default="http://127.0.0.1:5003")
    parser.add_argument("--amount", type=int, default=12500000, help="Raw token units")
    parser.add_argument("--timestamp", type=int, default=1800000000, help="Unix seconds in UTC")
    parser.add_argument("--mode", type=int, choices=(0, 1, 2), default=2)
    parser.add_argument("--decimals", type=int, default=6)
    parser.add_argument("--symbol", default="TKN")
    parser.add_argument("--chain-id", type=int, default=1)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    key = ECC.construct(curve="P-256", d=1) if args.test_key else ECC.import_key(args.issuer_key.read_bytes())
    token_key = ECC.import_key(args.token_issuer_key.read_bytes()) if args.token_issuer_key else key
    if not token_key.has_private() or token_key.curve != "NIST P-256":
        raise ValueError("Expected a private P-256 token issuer key")
    fields = (Field(FieldKind.TOKEN_AMOUNT, "Amount"), Field(FieldKind.DATETIME, "Deadline"),
              Field(FieldKind.ENUM, "Mode", choices=((0, "Open"), (1, "Done"), (2, "Hold"))))
    selector = keccak.new(digest_bits=256, data=b"setOrder(uint256,uint256,uint8)").digest()[:4]
    data = encode_calldata(selector, fields, (args.amount, args.timestamp, args.mode))
    description = sign_descriptor(descriptor_body(version=2, chain_id=args.chain_id,
        selector=selector, operation="Set order", fields=fields), key)
    body = metadata_body(args.chain_id, TEST_CONTRACT, args.symbol, args.decimals)
    metadata = body + DSS.new(token_key, "deterministic-rfc6979", encoding="der").sign(SHA256.new(TOKEN_DOMAIN + body))
    tx = build_transaction_preimage(chain_id=args.chain_id, nonce=3, gas_tip_cap=0,
        gas_fee_cap=2_550_000_000, gas=120000, to=TEST_CONTRACT, value=0, data=data)
    date = datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=args.timestamp)
    print(f"Raw amount: {args.amount}; token: {args.symbol}; decimals: {args.decimals}")
    print(f"Deadline: {date.isoformat()}; mode: {dict(fields[2].choices)[args.mode]} ({args.mode})")
    if args.dry_run:
        print(f"Built {len(description)} descriptor bytes, {len(metadata)} metadata bytes; no requests sent.")
        return

    def exchange(ins, p1=0, p2=0, data=b""):
        command = bytes([0xe0, ins, p1, p2, len(data)]) + data
        request = urllib.request.Request(args.url.rstrip("/") + "/apdu",
            data=json.dumps({"data": command.hex(), "tick_timeout": 0}).encode(),
            headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(request, timeout=600) as reply:
            response = bytes.fromhex(json.load(reply)["data"])
        if len(response) < 2 or response[-2:] != b"\x90\x00":
            raise RuntimeError(f"APDU {response[-2:].hex()}: check issuer keys, metadata and user decision")
        return response[:-2]

    path = b"\x05" + b"".join(n.to_bytes(4, "big") for n in (0x8000002c, 0x800000ee, 0x80000000, 0, 0))
    exchange(5, data=path)
    pk = b"".join(exchange(5, p2=i) for i in range(1, 12))[:2592]
    exchange(6, data=path)
    exchange(0x0a, data=metadata)
    exchange(0x0b, data=description)
    print("Review the formatted arguments, contract and fees on the emulator.", flush=True)
    chunks = [tx[i:i+255] for i in range(0, len(tx), 255)]
    for chunk in chunks[:-1]:
        exchange(6, p1=1, data=chunk)
    signature = exchange(6, p1=2, data=chunks[-1]) + b"".join(exchange(6, p1=2, p2=i) for i in range(1, 18))
    if not ML_DSA_87.verify(pk, keccak.new(digest_bits=256, data=tx).digest(), signature,
                          ctx=bytes.fromhex("5a4f4e4401010000")):
        raise RuntimeError("ML-DSA signature verification failed")
    print("Verified ML-DSA-87 signature. Nothing was broadcast.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError) as exc:
        sys.exit(str(exc))
