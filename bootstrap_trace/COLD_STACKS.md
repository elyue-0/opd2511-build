# Source experiment for the first MMU switch

The [unchanged kernels](README.md) install the high VBAR and stack addresses before the MMU is enabled. This experiment keeps the low vector and both physical stack addresses through the first synchronized translation, converts the two banked stack pointers, then installs and synchronizes the high vector. A single CPU running the new fragment reaches the arm_init target with the expected arguments in four separate virtual layouts.

**This is a compiled source fragment. Full kernel link, C execution, warm-start execution and physical handoff remain open.** The original complete kernels, diagnostic sources and EFI images are unchanged. No device test or boot package is provided.

## Source and controls

[cold_stacks.py](cold_stacks.py) reads the pinned UniXNU-derived start.s and the [original header and ABI inputs](../source_checks/README.md). It reuses the isolated cold prologue which preserves the incoming OS debug lock, masks DAIF and adds an ISB after the low VBAR write. The source transformation is limited to the current 4 KiB development profile. It rejects unreviewed protected-register and alternate-vector configurations. It leaves the contents following the warm trampoline label intact. The resulting text remains private to the temporary compilation directory.

The comparison expands the original cold range through the final RET. It uses the real native PAC header, the TTBR1 and SCTLR macros and the existing compiler options. Its 1,020 bytes including the separated entry branch and 18 relocated operations match the archived ordinary 52076903323 and strict 52137415235 standalone images independently. In each comparison relocation addresses are taken from that exact image.

The staged object has 1,052 text bytes and 20 relocations. The checks compare 992 bytes of corresponding unchanged instructions, including the 248 bytes of original authentication initialization, SCTLR setup and following controls. The additional pair of relocations is for the late cold-path high vector. In the shared block, one conditional branch leaves the warm vector write in place. The existing warm trampoline branch skips the new stack adjustments. The branch destination beyond the fragment is not executed. No debug or authentication keys are sampled.

## Measured fragment

[cold_guest.py](cold_guest.py) constructs an independent sparse test buffer. It contains the object resolved at the two measured symbol layouts, a verified 16-byte TTBR0 helper, the first 64 header bytes, 2 KiB from each vector page, the first 16 bytes at the C destination and synthetic empty-tree arguments. It never patches a kernel image. There is no complete vector handler or operating system in this guest. It only observes the normal path. See the [separate exception-return test](README.md) for actual SVC and ERET using an independent handler.

Each layout runs at both the original high address and across a 4 GiB carry. The observer single-steps three cold branches, verifies both stack banks, validates the initial 34 pages of translation tables, compares both aliases after each transition, then stops at the first C instruction without executing it. The following observations come from the strict carry fixture.

| Stop | Current SP | VBAR | SCTLR |
| --- | --- | --- | --- |
| Before enable | 0x900ce4000 | 0x90034e000 | 0xc50838 |
| After MMU ISB | 0x900ce4000 | 0x90034e000 | 0xfc54793d |
| High exception SP selected | 0xfffffff007eec000 | 0x90034e000 | 0xfc54793d |
| High interrupt SP selected | 0xfffffff007ee4000 | 0x90034e000 | 0xfc54793d |
| After high-vector ISB | 0xfffffff007ee4000 | 0xfffffff007548000 | 0xfc54793d |

The first capture failed its final host memory-budget check. Its records are excluded from the accepted evidence. Restricting the inputs to the required ranges and using sparse temporary files yielded the same four per-case records under the original 512 MiB limit. The second capture used 484,405,248 bytes at peak with swap disabled and no max or OOM events. The 72 accepted stops establish no latency, delivery or fault-handling guarantees on hardware.

## Replay

The source command needs the original WSL caches. Set OPD_COLD_GUEST to the direct2 directory of the archived source experiment. Without that variable the test uses the original local path. The same comparator supports a new directory for a separate fresh capture.

~~~sh
python3 -B -Werror -m bootstrap_trace.cold_stacks
python3 -B -Werror -m bootstrap_trace.cold_guest "$OPD_COLD_GUEST"
OPD_SOURCE_CHAIN="$PWD/chain" python3 -B -Werror -m unittest -v bootstrap_trace.test_cold_guest source_checks.test_compare
systemd-run --user --pipe --wait --quiet -p MemoryMax=512M -p MemorySwapMax=0 \
  --working-directory="$PWD" -- python3 -B -m bootstrap_trace.cold_guest "$NEW_FOLDER" --capture
~~~

The source-only JSON digest is 3d51165b3ad0073c7fe5b290002fc6e91f526814cc0e11c16886f87ea21afdbf. The full sorted fragment report including the final LF has SHA-256 2b27b00ee0d37d245bd0e17a466677aabe15e6117d6d10406e81fad5632ab526. Both checks consume the original caches without any CI submission.

## Full standalone checks

The fragment evidence above stays tied to its original kernels. The [new Apple profile](../build_replay/enforced/README.md) has a separate receipt. Its intake and three-product static audit both require --cold-stacks in a full checkout. Use the independently pinned standalone digest, build receipt digest and commit. Keep all kernels and private outputs outside Git. The following two observers use only QEMU.

First, [full_stacks.py](full_stacks.py) compares the linked bytes with the independent WSL object resolved using that same link. It loads all segments without modifying instructions. Each invocation tests one high placement with empty-tree arguments and a new output directory. Use placement high or carry. Retain the report on stdout. Omit --capture to replay it from the saved files.

~~~sh
systemd-run --user --pipe --wait --quiet -p MemoryMax=512M -p MemorySwapMax=0 \
  --working-directory="$PWD" -- python3 -B -m bootstrap_trace.full_stacks \
  "$CAPTURE" --placement "$PLACEMENT" --capture --kernel "$STANDALONE" --sha256 "$SHA256" \
  --report "$REPORT" --report-sha256 "$REPORT_SHA256" --revision "$REVISION"
~~~

Second, [stack_switch.py](../chain/stack_switch.py) observes the standard diskless low-PA firmware run. It samples both banked stack pointers and VBAR in the same chain that supplies the virtual ADT and enters C. The firmware path and direct TCG path start with different SCTLR values. The three shared stops must agree with the regular firmware snapshots. The running observer reads both aliases after the first translation ISB, after installing high VBAR and at the C target. The offline replay checks saved registers and linked bytes. It cannot independently replay every live debugger memory read.

~~~sh
python3 -B chain/run.py --kernel "$STANDALONE" --sha256 "$SHA256" \
  --early-log --enforced-defaults --cold-stacks
python3 -B chain/verify_saved.py "$CHAIN" --kernel "$STANDALONE" --sha256 "$SHA256" \
  --require-enforced-defaults --require-cold-stacks
OPD_STACK_CHAIN="$CHAIN" OPD_STACK_KERNEL="$STANDALONE" OPD_DEFAULTS_HISTORY=1 \
  python3 -B -Werror -m unittest -v chain.test_stack_switch chain.test_boot_defaults
~~~

These observations do not exercise the warm trampoline, actual exception delivery or Android hardware. The direct observer stops before executing arm_init. The firmware observer stops at entry to arm_vm_init.

The [complete strict link and four-capture comparison](STRICT_PAIR.md) records the later Apple job and the two distinct ArmVirt firmware experiments. The archived source-only result above remains unchanged.
