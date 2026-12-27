#!/usr/bin/env bash
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
cd "$HERE"
export EDK2="$(realpath ../../edk2-clangpdb)"
export CLANG_BIN=/usr/lib/llvm-22/bin/
export PYTHONDONTWRITEBYTECODE=1
export EDK_TOOLS_PATH="$EDK2/BaseTools"
export PYTHON_COMMAND=python3
export PATH="$EDK_TOOLS_PATH/BinWrappers/PosixLike:$EDK_TOOLS_PATH/Source/C/bin:$CLANG_BIN:$PATH"
out=$(mktemp -d "$HERE/run-XXXXXX")
echo "$out"
tests=(0 1)
if [[ $# -eq 1 ]]; then
    payload=$(realpath "$1")
    tests=(0)
fi
for test in "${tests[@]}"; do
    r=$out/$test
    python3 "$HERE/stage.py" "$r" "$test"
    if [[ $# -eq 1 ]]; then
        python3 "$HERE/../chain/stage.py" "$r" "$payload"
    fi
    export WORKSPACE="$r/workspace"
    export PACKAGES_PATH="$EDK2:$r"
    export CONF_PATH="$WORKSPACE/Conf"
    mkdir -p "$CONF_PATH" "$r/esp/EFI/BOOT"
    for name in tools_def target build_rule; do cp "$EDK_TOOLS_PATH/Conf/$name.template" "$CONF_PATH/$name.txt"; done
    cd "$WORKSPACE"
    build -p Opd2511B22Pkg/Opd2511B22Pkg.dsc -a AARCH64 -b DEBUG -t CLANGPDB -n 2 > "$r/build.log" 2>&1 || { tail -30 "$r/build.log"; exit 1; }
    cp Build/Opd2511B28/DEBUG_CLANGPDB/AARCH64/QemuRamWitness.efi "$r/esp/EFI/BOOT/BOOTAA64.EFI"
    sha256sum "$r/esp/EFI/BOOT/BOOTAA64.EFI"
done
