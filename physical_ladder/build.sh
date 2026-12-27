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
mkdir -p "$ws/m1-work/physical-ladder"
out=$(mktemp -d "$ws/m1-work/physical-ladder/run-XXXXXXXX")
echo "$out"
python3 -B "$here/stage_ladder.py" "$out" "$@"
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
if test -f "$out/board-release"; then
    # Keep the original debug file and PDB together in the module's DEBUG
    # directory. Only this fresh build's board output is packaged for replay.
    debug="$bin/Opd2511B22Pkg/Application/Board/DEBUG/BoardPanelObserver.efi"
    cmp "$debug" "$bin/BoardPanelObserver.efi"
    GenFw --zero -o "$bin/BoardPanelObserver.efi" "$debug"
fi
sha256sum "$bin/"*PanelObserver.efi
