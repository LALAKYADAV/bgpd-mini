#!/usr/bin/env bash
# Builds the libFuzzer target with AddressSanitizer + UBSan, makes a seed corpus
# from the real routing table, and runs the fuzzer.
#
#   fuzz/build_fuzzer.sh [SECONDS]      (default 300)
set -euo pipefail
cd "$(dirname "$0")/.."
SECS=${1:-300}
mkdir -p build-fuzz fuzz/corpus fuzz/crashes

# On Ubuntu 22.04 clang picks gcc-12's directory, which may have no libstdc++;
# point it at gcc-11's headers and library explicitly.
GCCFLAGS=""
if [ -d /usr/include/c++/11 ] && [ ! -e /usr/lib/gcc/x86_64-linux-gnu/12/libstdc++.so ]; then
  GCCFLAGS="-nostdinc++ -isystem /usr/include/c++/11 -isystem /usr/include/x86_64-linux-gnu/c++/11 -L/usr/lib/gcc/x86_64-linux-gnu/11"
fi

SRCS="src/message.cpp src/framer.cpp src/routes_file.cpp"
# shellcheck disable=SC2086
clang++ -std=c++20 -O1 -g $GCCFLAGS -Isrc -fsanitize=fuzzer,address,undefined \
  -fno-sanitize-recover=undefined fuzz/fuzz_update.cpp $SRCS -o build-fuzz/fuzz_update
# shellcheck disable=SC2086
clang++ -std=c++20 -O1 $GCCFLAGS -Isrc fuzz/make_corpus.cpp $SRCS -o build-fuzz/make_corpus

if [ -f data/routes.txt ] && [ -z "$(ls -A fuzz/corpus)" ]; then
  build-fuzz/make_corpus data/routes.txt fuzz/corpus
fi
echo "seed corpus: $(ls fuzz/corpus | wc -l) files"

build-fuzz/fuzz_update fuzz/corpus -max_total_time="$SECS" -max_len=4200 \
  -artifact_prefix=fuzz/crashes/ -print_final_stats=1 2>&1 | tee build-fuzz/fuzz.log | grep -E "^#|DONE|ERROR|VIOLATION|stat::" | tail -25
