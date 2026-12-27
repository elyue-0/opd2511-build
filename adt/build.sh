#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
src=$(realpath "${1:?supply the derived M1 XNU directory}")
uni=$(realpath "${2:?supply the pinned UniXNU checkout}")
test -f "$uni/scripts/unixnu/devicetree.py"
cd "$src/pexpert"
sha256sum -c - <<'SOURCES'
8dccf6192ddaf4c77e504912a44883447a2eae23e3c7f149e0b0997042903614  gen/device_tree.c
479a74f100116358a0e425d8deefc62c5bcbee72e49e69721c9e2d9c53465cd3  pexpert/arm64/boot.h
4778156e16addc5cd631be849e6cb72c2eed7c6de6346e3638e5e5756a31e37c  pexpert/device_tree.h
SOURCES
mkdir -p "$here/out/host" "$here/out/tmp"
cd "$here/out"
export TMPDIR=$PWD/tmp
printf '%s\n' "$uni" > unixnu-root
for f in "$src/pexpert"/{gen/device_tree.c,pexpert/arm64/boot.h,pexpert/device_tree.h}; do
  sed '/^#include /d' "$f" > "host/$(basename "$f")"
done
clang-22 -Ihost -std=gnu11 -O2 -g -Werror -fsanitize=undefined -fno-sanitize-recover=all ../host-check.c -o host/check

# Optional, separate test fixture. A real kernel run only needs the host reader.
if [[ "${3:-}" != "--fixtures" ]]; then exit 0; fi
asm="$here/../entry/slice"
sha256sum -c <<EOF
7b983af568a64263217ff012072dc7442b066e8c18e9987eee4a240a242144e1  $src/bsd/kern/kdebug.c
96647ce7e511e567e9c2640074adc92f5427cbb356b23110872aa5964f341db2  $src/bsd/sys/kdebug_private.h
45de0203db2d11a16e22e0a788b1ce22effdfe020eca1dfdd66d925ddee2c06c  $asm/startup.S
EOF
mkdir -p slice
sed -n '252,274p' "$src/bsd/sys/kdebug_private.h" > slice/events.h
{ sed -n '1061,1101p' "$src/bsd/kern/kdebug.c"; sed -n '937,943p' "$src/bsd/kern/kdebug.c"; } > slice/events.inc
sed 's/^  brk #0x711$/  b _fixture_run/' "$asm/startup.S" > slice/fixture.S
clang-22 --target=arm64e-apple-ios27.0 -DKERNEL=1 -DKERNEL_PRIVATE=1 -DXNU_KERNEL_PRIVATE=1 \
  -D__arm64__=1 -DASSEMBLER -D__ASSEMBLER__ -DARM64_BOARD_CONFIG_BCM2837 -ffreestanding -Werror -c \
  -I "$asm" -I "$src/osfmk" -I "$src/pexpert" -I "$src/EXTERNAL_HEADERS" slice/fixture.S -o slice/start.o
clang-22 --target=arm64e-apple-ios27.0 -ffreestanding -fno-builtin -fno-stack-protector -mno-implicit-float \
  -fno-optimize-sibling-calls -Wall -Wextra -Werror -O2 -I slice -c ../fixture.c -o slice/events.o
ld64.lld-22 -arch arm64e -platform_version ios 27.0 27.0 -e __start -o slice/log-lab.macho slice/start.o slice/events.o
