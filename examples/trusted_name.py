#!/usr/bin/env python3
"""Review an issuer-signed QNS name in Speculos; no node lookup or broadcast."""
import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests"))
from contacts import exchange, raw_address
from application_client.trusted_names import DOMAIN, name_body
from application_client.transaction import build_transaction_preimage


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", default="http://127.0.0.1:5003")
    parser.add_argument("--name", default="alice.qrl")
    parser.add_argument("--address", default="Q" + "11" * 64)
    parser.add_argument("--chain-id", type=int, default=1)
    parser.add_argument("--path", default="m/44'/238'/0'/0/0")
    key_group = parser.add_mutually_exclusive_group(required=True)
    key_group.add_argument("--test-key", action="store_true",
                           help="Public test authority; requires DEBUG=1 QNS_NAME_TEST_KEY=1")
    key_group.add_argument("--issuer-key", type=Path, help="Local P-256 PEM key for a configured issuer")
    args = parser.parse_args()
    from Crypto.Hash import SHA256, keccak
    from Crypto.PublicKey import ECC
    from Crypto.Signature import DSS
    from ragger.bip import pack_derivation_path
    from dilithium_py.ml_dsa import ML_DSA_87
    address = raw_address(args.address)
    # Validate user input before opening a request on the device.
    name_body(args.chain_id, address, args.name, bytes(32))
    key = ECC.construct(curve="P-256", d=1) if args.test_key else ECC.import_key(args.issuer_key.read_bytes())
    if not key.has_private() or key.curve != "NIST P-256":
        raise ValueError("Expected a private P-256 issuer key")
    print("Local attestation demo: no QRNS lookup. This does not prove that the name is registered.")
    path = pack_derivation_path(args.path)
    exchange(args.url, 5, path)
    pk = b"".join(exchange(args.url, 5, p2=i) for i in range(1, 12))[:2592]
    exchange(args.url, 6, path)
    challenge = exchange(args.url, 0x11)
    body = name_body(args.chain_id, address, args.name, challenge)
    signature = DSS.new(key, "deterministic-rfc6979", encoding="der").sign(SHA256.new(DOMAIN + body))
    exchange(args.url, 0x12, body + signature)
    tx = build_transaction_preimage(chain_id=args.chain_id, nonce=3, gas_tip_cap=0,
                                     gas_fee_cap=2_550_000_000, gas=25000, to=address, value=10**18)
    print(f"Review {args.name} and its full address on the device.")
    reply = b""
    for offset in range(0, len(tx), 255):
        chunk = tx[offset:offset + 255]
        reply = exchange(args.url, 6, chunk, p1=2 if offset + len(chunk) == len(tx) else 1)
    signature = reply + b"".join(exchange(args.url, 6, p1=2, p2=i) for i in range(1, 18))
    digest = keccak.new(digest_bits=256, data=tx).digest()
    if not ML_DSA_87.verify(pk, digest, signature[:4627], ctx=bytes.fromhex("5a4f4e4401010000")):
        raise RuntimeError("ML-DSA signature did not verify")
    print("ML-DSA-87 signature verified. Nothing was broadcast.")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, RuntimeError) as exc:
        sys.exit(str(exc))
