#!/usr/bin/env python3
"""Compare raw call data and the signing hash in Speculos. No network broadcast."""
import argparse
import json
import sys
import urllib.request

from Crypto.Hash import keccak
from dilithium_py.ml_dsa import ML_DSA_87
from ragger.bip import pack_derivation_path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", default="http://127.0.0.1:5003")
    parser.add_argument("--split", action="store_true", help="Pause for review on a middle APDU too")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    # Fixed type-2 test vector from test_debug_call, with a 132-byte data field.
    selector = bytes.fromhex("a9059cbb")
    word1, word2 = bytes(range(64)), (10_000_000).to_bytes(64, "big")
    recipient = bytes.fromhex("b94f5374fce5edbc8e2a8697c15331677e6ebf0b") + b"\xaa" * 44
    prefix = bytes.fromhex("02f8e701038477359400850ba43b74008261a8b840") + recipient
    prefix += bytes.fromhex("88016345785d8a0000b884")
    transaction = prefix + selector + word1 + word2 + bytes.fromhex("c08301000080")
    digest = keccak.new(digest_bits=256, data=transaction).digest()
    print(f"Selector  {selector.hex()}\nWord 1    {word1.hex()}\nWord 2    {word2.hex()}")
    print(f"Tx hash   {digest.hex()}")
    if args.dry_run:
        return

    def exchange(ins, p1=0, p2=0, data=b""):
        apdu = bytes([0xe0, ins, p1, p2, len(data)]) + data
        request = urllib.request.Request(
            args.url.rstrip("/") + "/apdu",
            data=json.dumps({"data": apdu.hex(), "tick_timeout": 0}).encode(),
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(request, timeout=600) as response:
            reply = bytes.fromhex(json.load(response)["data"])
        if reply[-2:] != b"\x90\x00":
            raise RuntimeError(f"APDU rejected ({reply[-2:].hex()})")
        return reply[:-2]

    print("Enable Blind signing and Debug contracts in Speculos before running this example.")
    path = pack_derivation_path("m/44'/238'/0'/0/0")
    exchange(5, data=path)
    public_key = b"".join(exchange(5, p2=i) for i in range(1, 12))[:2592]
    exchange(6, data=path)
    print("Review the example on the emulator.", flush=True)
    if args.split:
        split = len(prefix) + 4 + 32
        exchange(6, p1=1, data=transaction[:split])
        transaction = transaction[split:]
    signature = exchange(6, p1=2, data=transaction)
    signature += b"".join(exchange(6, p1=2, p2=i) for i in range(1, 18))
    if not ML_DSA_87.verify(public_key, digest, signature, ctx=bytes.fromhex("5a4f4e4401010000")):
        raise RuntimeError("Signature verification failed")
    print("Verified ML-DSA-87 signature. Nothing was broadcast.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError) as exc:
        sys.exit(str(exc))
