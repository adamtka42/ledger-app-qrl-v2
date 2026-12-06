#!/usr/bin/env python3
"""Generate parser seeds without Crypto or a trusted signing credential."""
from pathlib import Path
import sys
import zipfile


def main():
    with zipfile.ZipFile(Path(sys.argv[1]), "w", zipfile.ZIP_DEFLATED) as archive:
        for count in (1, 2, 3):
            for width in (1, 12):
                operation = b"Configure account"
                prefix = b"\x01" + (1).to_bytes(32, "big") + b"\x44" * 64 + b"\x12" * 4
                body = prefix + bytes([len(operation)]) + operation + bytes([count])
                for kind in range(1, count + 1):
                    body += bytes([kind, width]) + b"A" * width
                # Valid DER structure only; the fuzzer tests parsing, never authentication.
                seed = body + bytes.fromhex("3006020101020101")
                archive.writestr(f"fields_{count}_label_{width}", seed)
        prefix = b"\x02" + (1).to_bytes(32, "big") + b"\x44" * 64 + b"\x12" * 4
        fields = bytes([3]) + b"Set" + bytes([3, 4, 6]) + b"Amount"
        fields += bytes([255, 5, 4]) + b"When" + bytes([6, 4]) + b"Mode"
        fields += bytes([3, 0, 4]) + b"Open" + bytes([1, 4]) + b"Done"
        fields += bytes([2, 4]) + b"Hold"
        seed = prefix + fields + bytes.fromhex("3006020101020101")
        archive.writestr("v2-formats", seed)
        archive.writestr("v2-values", bytes([0xf2, len(seed)]) + seed + bytes(range(128)))
        # Two independent enum ranges, overlapping captions/codes, then an amount.
        fields = bytes([3]) + b"Set" + bytes([3, 6, 1]) + b"A"
        fields += bytes([2, 7, 4]) + b"Open" + bytes([9, 4]) + b"Done"
        fields += bytes([6, 1]) + b"B" + bytes([2, 1, 4]) + b"Open" + bytes([7, 4]) + b"Hold"
        fields += bytes([4, 1]) + b"Q" + bytes([255])
        seed = prefix + fields + bytes.fromhex("3006020101020101")
        archive.writestr("v2-two-enums", bytes([0xf2, len(seed)]) + seed + bytes(range(128)))
        fields = bytes([3]) + b"Set" + bytes([3, 1, 1]) + b"T"
        fields += bytes([4, 1]) + b"A" + bytes([0, 4, 1]) + b"B" + bytes([255])
        seed = prefix + fields + bytes.fromhex("3006020101020101")
        archive.writestr("v2-two-amounts", bytes([0xf2, len(seed)]) + seed + bytes(range(128)))


if __name__ == "__main__":
    main()
