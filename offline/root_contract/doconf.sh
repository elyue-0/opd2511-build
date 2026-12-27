#!/usr/bin/env bash
# Reproduce the configuration comparison with the original XNU host tools.
# Run from the repository root. Leave the build output in its own directory.
set -euo pipefail
umask 077
root=$(pwd)
xnu=$(realpath "$1")
src=$xnu/SETUP/config
out=$(mktemp -d "$(realpath ../m1-work)/doconf-XXXXXXXX")
echo "$out"
mkdir -p "$out/SETUP/config"
(
    cd "$out/SETUP/config"
    bison -y -d -o parser.c "$src/parser.y"
    flex --header-file=lexer.yy.h -o lexer.yy.c "$src/lexer.l"
    cc -O0 -I"$src" -I. -DYY_NO_INPUT \
        "$src"/{externs,main,mkheaders,mkioconf,mkmakefile,openp,searchp}.c \
        parser.c lexer.yy.c -o config
)
export OBJROOT="$out" SRCROOT="$xnu" SOURCE="$xnu/bsd/conf"
for variant in old new; do
    dir="$out/$variant"
    mkdir -p "$dir/config" "$dir/bsd"
    cp "$xnu"/config/{MASTER,MASTER.arm64.bcm2837} "$dir/config/"
    if [[ $variant == new ]]; then
        PYTHONPATH="$root/m1" python3 -B -c \
            'import pathlib,pseudo,sys; pseudo.configure(pathlib.Path(sys.argv[1]))' "$dir"
    fi
    csh -f "$src/doconf" -c -cpu arm64 -soc bcm2837 -platform iPhoneOS \
        -d "$dir/bsd" -s "$SOURCE" -m "$dir/config" DEVELOPMENT
done
cmp "$out/old/bsd/Makefile" "$out/new/bsd/Makefile"
target="$out/cross/bsd/DEVELOPMENT"
mkdir -p "$target"
cp "$out/new/bsd/ioconf.c" "$target/"
clang-22 --target=arm64e-apple-ios27 -ffreestanding -mkernel -DDRIVER_PRIVATE \
    -I"$xnu/bsd" -c "$target/ioconf.c" -o "$target/ioconf.o"
PYTHONPATH="$root/m1" python3 -B - "$out" <<'PY'
import json, pseudo, subprocess, sys
from pathlib import Path
out=Path(sys.argv[1])
def names(path, flag):
    return set(subprocess.check_output(["llvm-nm-22",flag,"-j",path],text=True).splitlines())
print(json.dumps(pseudo.audit(out/"cross",(out/"old/bsd/ioconf.c").read_text(),names)))
PY
python3 -B offline/root_contract/linked_devices.py --config-root "$out" --self-test
