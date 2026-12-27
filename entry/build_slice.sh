#!/usr/bin/env bash
# A fixture built from the pinned startup macros and code with synthetic storage only.
set -euo pipefail
src=$(realpath "${1:?pass the derived XNU source path}")
cd "$(dirname "$0")"
export PYTHONDONTWRITEBYTECODE=1
start="$src/osfmk/arm64/start.s"
echo "5cb1e85de4a7eede67a95141fff018917522b389ef223e5cee8b1084ec757032  $start" | sha256sum -c -
mkdir -p slice
for check in \
 'machine_routines_asm.s e75b634eb8a799096637ae6ba14c575397b41fcc9f571df3a69e224ce24934c8' \
 'proc_reg.h 6034310e47ffc5a127fde6ba4fc61c0669b2fffec146cfcb36beb920b2ff3525' \
 'asm.h 1e9ee0b423048c19b0d1d11877f3537bc25643ade1a873751f382e0973c29fb1' \
 'pac_asm.h 4ecb16d26b70cf4d8b10df5ee3e3e8714fe68f8cbf2b506bae7971af7c7e8c4e'; do
  read -r name hash <<< "$check"
  echo "$hash  $src/osfmk/arm64/$name" | sha256sum -c -
done
cat > slice/assym.s <<'EOF'
#define BA_VIRT_BASE 8
#define BA_PHYS_BASE 16
#define BA_MEM_SIZE 24
#define BA_BOOT_FLAGS 0x470
#define BOOTSTRAP_TABLE_BYTES (ARM_PGBYTES*34)
#define PGBYTES ARM_PGBYTES
EOF
{
cat <<'EOF'
#include <pexpert/arm64/board_config.h>
#include <arm64/proc_reg.h>
#define EXT(x) _ ## x
#define LEXT(x) EXT(x):
#include <arm64/pac_asm.h>
#define VM_KERNEL_LINK_ADDRESS 0xfffffff007004000
.text
EOF
sed -n '/^\.macro MOV64$/,/^\.endmacro$/p; /^\.macro ARM64_PROLOG$/,/^\.endmacro$/p' "$src/osfmk/arm64/asm.h"
sed -n '47,92p;234,238p;377,676p' "$start"
cat <<'EOF'
.globl _after_tcr
_after_tcr:
EOF
sed -n '677,841p;905,913p' "$start"
cat <<'EOF'
.text
Ltrampoline:
  brk #0x710
EOF
sed -n '310,322p' "$src/osfmk/arm64/machine_routines_asm.s"
cat <<'EOF'
// Non-callable sentinels in this fixture. Execution must stop before them.
.globl _slice_arm_init
_slice_arm_init:
  brk #0x711
.balign 4096
_ExceptionVectorsBase:
_LowExceptionVectorBase:
  brk #0x712
.data
_cpu_ttep: .quad 0
.balign 4096
.globl _bootstrap_pagetables
_bootstrap_pagetables:
  .space BOOTSTRAP_TABLE_BYTES
  .space 16384
_excepstack_top:
  .space 16384
_intstack_top:
EOF
} | sed 's/EXT(arm_init)/EXT(slice_arm_init)/g' > slice/startup.S
clang-22 --target=arm64e-apple-ios27.0 -DKERNEL=1 -DKERNEL_PRIVATE=1 -DXNU_KERNEL_PRIVATE=1 \
  -D__arm64__=1 -DASSEMBLER -D__ASSEMBLER__ -DARM64_BOARD_CONFIG_BCM2837 -ffreestanding -Werror -c \
  -I slice -I "$src/osfmk" -I "$src/pexpert" -I "$src/EXTERNAL_HEADERS" slice/startup.S -o slice/startup.o
ld64.lld-22 -arch arm64e -platform_version ios 27.0 27.0 -e __start -o slice/startup.macho slice/startup.o
llvm-nm-22 -n slice/startup.macho
llvm-objdump-22 --macho --private-headers slice/startup.macho > slice/headers.txt
