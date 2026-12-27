#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
ws=$(realpath "$here/../..")
export EDK2="$ws/edk2-clangpdb" CLANG_BIN=/usr/lib/llvm-22/bin/
export PYTHONDONTWRITEBYTECODE=1 PYTHON_COMMAND=python3
export EDK_TOOLS_PATH="$EDK2/BaseTools"
export PATH="$EDK_TOOLS_PATH/BinWrappers/PosixLike:$EDK_TOOLS_PATH/Source/C/bin:$CLANG_BIN:$PATH"
export TMPDIR="$ws/m1-work/ebs-ladder"
umask 077
mkdir -p "$TMPDIR"
top=$(mktemp -d "$TMPDIR/run-XXXXXXXX")
echo "$top"
for mode in normal/0 normal/1 partial-violet/0 partial-cyan/0; do
    r="$top/$mode"
    python3 -B "$here/prepare.py" "$r"
    export WORKSPACE="$r/workspace"
    export PACKAGES_PATH="$EDK2:$r"
    export CONF_PATH="$WORKSPACE/Conf"
    mkdir -p "$CONF_PATH"
    for name in tools_def target build_rule; do cp "$EDK_TOOLS_PATH/Conf/$name.template" "$CONF_PATH/$name.txt"; done
    cd "$WORKSPACE"
    build -p Opd2511B22Pkg/Opd2511B22Pkg.dsc -a AARCH64 -b DEBUG -t CLANGPDB -n 2 >"$r/build.log" 2>&1 || { tail -25 "$r/build.log"; exit 1; }
    cp Build/Opd2511B28/DEBUG_CLANGPDB/AARCH64/QemuObservation.efi "$r/QemuObservation.efi"
    cp Build/Opd2511B28/DEBUG_CLANGPDB/AARCH64/Opd2511B22Pkg/Application/Qemu/OUTPUT/QemuObservation.map "$r/link.map"
done
