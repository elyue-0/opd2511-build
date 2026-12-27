#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
ws=$(realpath "$here/../..")
export EDK2="$ws/edk2-clangpdb"
export CLANG_BIN=/usr/lib/llvm-22/bin/
export EDK_TOOLS_PATH="$EDK2/BaseTools"
export PYTHONDONTWRITEBYTECODE=1
export PYTHON_COMMAND=python3
export PATH="$EDK_TOOLS_PATH/BinWrappers/PosixLike:$EDK_TOOLS_PATH/Source/C/bin:$CLANG_BIN:$PATH"
umask 077
profile=()
if [[ "${1:-}" == --guarded ]]; then
    profile=(--guarded)
    shift
fi
ref=()
if [[ "${1:-}" == --reproduce ]]; then
    [[ $# -ge 5 ]] || { echo "expected reference, manifest, Board and Qemu SHA-256" >&2; exit 2; }
    ref=("$(realpath "$2")" "$3" "$4" "$5")
    shift 5
fi
[[ $# == 4 && "$1" == --kernel && "$3" == --sha256 ]] || {
    echo "expected --kernel PATH --sha256 DIGEST" >&2; exit 2
}
set -- --kernel "$(realpath "$2")" --sha256 "$4"
mkdir -p "$ws/m1-work/entry-integration"
out=$(mktemp -d "$ws/m1-work/entry-integration/run-XXXXXXXX")
echo "$out"
python3 -B "$here/stage.py" "$out" "$@" "${profile[@]}"
if (( ${#ref[@]} )); then
    python3 -B "$here/reproduce.py" stage "$out" "${ref[@]}"
fi
export WORKSPACE="$out/workspace" PACKAGES_PATH="$EDK2:$out"
export CONF_PATH="$WORKSPACE/Conf"
mkdir -p "$CONF_PATH"
for name in tools_def target build_rule; do cp "$EDK_TOOLS_PATH/Conf/$name.template" "$CONF_PATH/$name.txt"; done
cd "$out"
for target in Board Qemu; do
    gcc -std=c11 -Wall -Wextra -Werror -fshort-wchar -fsyntax-only -I host-tests "Opd2511B22Pkg/Application/$target.c"
    gcc -E -P -I host-tests "Opd2511B22Pkg/Application/$target.c" > "$target.i"
done
cd "$WORKSPACE"
build -p Opd2511B22Pkg/Opd2511B22Pkg.dsc -a AARCH64 -b DEBUG -t CLANGPDB -n 2 > "$out/build.log" 2>&1 || { tail -30 "$out/build.log"; exit 1; }
bin=Build/Opd2511B28/DEBUG_CLANGPDB/AARCH64
python3 -B "$out/tools/audit_stack.py" "$bin"
for target in Board Qemu; do
    image="${target}EntryLogger.efi"
    debug="$bin/Opd2511B22Pkg/Application/$target/DEBUG/$image"
    cmp "$debug" "$bin/$image"
    GenFw --zero -o "$bin/$image" "$debug"
    sha256sum "$bin/$image"
    python3 -B "$here/../board_entry_memory/pe_audit.py" --pe "$bin/$image" \
        --pe-sha256 "$(sha256sum "$bin/$image" | cut -d' ' -f1)" --require-log "$@" > "$out/$target.pe.json"
done
if (( ${#ref[@]} )); then
    python3 -B "$here/reproduce.py" compare "$out" "${ref[@]}"
fi
