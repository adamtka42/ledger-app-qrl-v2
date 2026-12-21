#!/bin/bash -eu

# build fuzzers

pushd fuzzing
cmake -DBOLOS_SDK=../BOLOS_SDK -Bbuild -H.
make -C build
mv ./build/fuzz_tx_parser "${OUT}"
mv ./build/fuzz_tx_format "${OUT}"
mv ./build/fuzz_trusted_contact "${OUT}"
mv ./build/fuzz_trusted_name "${OUT}"
popd
python3 - "$OUT/fuzz_trusted_contact_seed_corpus.zip" <<'PYTHON'
from zipfile import ZipFile
import sys
with ZipFile(sys.argv[1], "w") as corpus:
    for name, chain in ((b"Alice", 1), (b"ABCDEFGHIJKLMNOPQRSTUVWX", 2**256 - 1)):
        body = b"\x01" + chain.to_bytes(32, "big") + bytes.fromhex("11" * 64) + bytes([len(name)]) + name
        corpus.writestr(name.decode(), body)
PYTHON
python3 - "$OUT/fuzz_trusted_name_seed_corpus.zip" <<'PYTHON'
from zipfile import ZipFile
import sys
with ZipFile(sys.argv[1], "w") as corpus:
    for name in (b"a.qrl", b"sub.alice.qrl", b"abcdefghijklmnopqrst.qrl"):
        body = b"\x01" + (1).to_bytes(32, "big") + b"\x11" * 64 + bytes([len(name)]) + name
        corpus.writestr(name.decode(), body + b"\x55" * 32 + bytes.fromhex("3006020101020101"))
PYTHON
