#!/bin/bash -eu

# build fuzzers

pushd fuzzing
cmake -DBOLOS_SDK=../BOLOS_SDK -Bbuild -H.
make -C build
mv ./build/fuzz_tx_parser "${OUT}"
mv ./build/fuzz_tx_format "${OUT}"
mv ./build/fuzz_contract_call "${OUT}"
cp fuzz_contract_call.options "${OUT}"
python3 generate_contract_corpus.py "${OUT}/fuzz_contract_call_seed_corpus.zip"
mv ./build/fuzz_nft_call "${OUT}"
python3 generate_nft_corpus.py "${OUT}/fuzz_nft_call_seed_corpus.zip"
popd

# Seed the existing parser target so mutations reach nested access-list parsing.
python3 - "$OUT/fuzz_tx_parser_seed_corpus.zip" <<'PYTHON'
from pathlib import Path
import sys
from zipfile import ZipFile
with ZipFile(sys.argv[1], "w") as corpus:
    for seed in sorted(Path("fuzzing/seeds").glob("*.bin")):
        corpus.write(seed, seed.name)
PYTHON
