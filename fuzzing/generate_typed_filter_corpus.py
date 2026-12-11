#!/usr/bin/env python3
"""Package precomputed records and payloads; needs no crypto library or private key."""
from pathlib import Path
import sys
import zipfile

with zipfile.ZipFile(sys.argv[1], "w", zipfile.ZIP_DEFLATED) as archive:
    vectors = Path(__file__).resolve().parents[1] / "unit-tests/fixtures/typed_filters.txt"
    for line in vectors.read_text().splitlines():
        name, _, payload, records = line.split()
        packets = [bytes.fromhex(record) for record in records.split(",")]
        seed = bytes([len(packets)]) + b"".join(bytes([len(p)]) + p for p in packets)
        archive.writestr(name, seed + bytes.fromhex(payload))
