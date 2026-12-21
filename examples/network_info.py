#!/usr/bin/env python3
"""Display a synthetic transfer on an additional network in Speculos.

Build with DEBUG=1 NETWORK_INFO_TEST_KEY=1. The public test issuer is insecure.
No node connection or blockchain broadcast is performed.
"""
import argparse
import json
from pathlib import Path
import sys
import urllib.request

from Crypto.Hash import keccak
from dilithium_py.ml_dsa import ML_DSA_87

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests"))
from application_client.network_info import make_test_network_info
from application_client.transaction import build_transaction_preimage


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", default="http://127.0.0.1:5003")
    parser.add_argument("--test-key", action="store_true", required=True, help="Use the insecure demo issuer")
    parser.add_argument("--name", default="Devnet")
    parser.add_argument("--symbol", default="DEV")
    parser.add_argument("--chain-id", type=int, default=3151908)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    descriptor = make_test_network_info(args.chain_id, args.name, args.symbol)
    tx = build_transaction_preimage(chain_id=args.chain_id, nonce=0, gas_tip_cap=1_000_000_000,
                                    gas_fee_cap=2_550_000_000, gas=21_000, to=b"\x44" * 64, value=10**18)
    print(f"TEST network {args.name} ({args.chain_id}), sending 1 {args.symbol}")
    if args.dry_run:
        print(f"Built {len(descriptor)} descriptor bytes and {len(tx)} transaction bytes; no requests sent.")
        return

    def exchange(ins, p1=0, p2=0, data=b""):
        command = bytes([0xe0, ins, p1, p2, len(data)]) + data
        request = urllib.request.Request(args.url.rstrip("/") + "/apdu",
                                         data=json.dumps({"data": command.hex(), "tick_timeout": 0}).encode(),
                                         headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(request, timeout=600) as response:
            reply = bytes.fromhex(json.load(response)["data"])
        status = reply[-2:].hex()
        if len(reply) < 2 or status != "9000":
            errors = {"6a9c": "Rebuild with DEBUG=1 NETWORK_INFO_TEST_KEY=1",
                      "6a9b": "Network description signature rejected",
                      "6a9a": "Malformed or reserved network description",
                      "b007": "Finish the pending signing session first"}
            raise RuntimeError(errors.get(status, f"APDU rejected: {status}"))
        return reply[:-2]

    path = b"\x05" + b"".join(n.to_bytes(4, "big") for n in [0x8000002c, 0x800000ee, 0x80000000, 0, 0])
    exchange(5, data=path)
    public_key = b"".join(exchange(5, p2=i) for i in range(1, 12))[:2592]
    exchange(0x30, data=descriptor)
    exchange(6, data=path)
    print("Review the network, recipient, amount and fees in Speculos, then approve or reject.", flush=True)
    first = exchange(6, p1=2, data=tx)
    signature = first + b"".join(exchange(6, p1=2, p2=i) for i in range(1, 18))
    digest = keccak.new(digest_bits=256, data=tx).digest()
    if len(signature) != 4627 or not ML_DSA_87.verify(public_key, digest, signature,
                                                    ctx=bytes.fromhex("5a4f4e4401010000")):
        raise RuntimeError("ML-DSA signature verification failed")
    print("Verified ML-DSA-87 signature. Nothing was broadcast to a blockchain.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError) as exc:
        sys.exit(str(exc))
