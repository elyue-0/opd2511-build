# QEMU Apple Device Tree and early XNU RAM probe

Run from the repository root. Use the pinned UniXNU checkout, the M1-derived XNU source, and an unstripped local arm64e executable with the plaintext SHA-256 from CI. The build stores the local UniXNU path under `adt/out/`. Set `UNIXNU_ROOT` to override it.

```sh
bash adt/build.sh "$XNU" "$UNIXNU_ROOT"
python3 -B adt/run.py --kernel "$KERNEL" --sha256 "$SHA256"
python3 -B adt/verify_saved.py "$RESULT_DIRECTORY" --kernel "$KERNEL" --sha256 "$SHA256"
```

The default probe requires standalone threaded fixups and stops at the entrance to `arm_vm_init`. For a collection input, add `--stop-at-arm-init` to stop before the first C instruction. The earlier stop does not qualify standalone fixups.

The observer uses a diskless single-core QEMU TCG guest. It builds an Apple-format tree from the matching QEMU FDT, checks it with the pinned XNU SecureDT reader on the host, and checks virtual addresses after the guest enables translation. The modeled clock uses one counted instruction per virtual ns. The actual guest counter frequency must match the tree. Kdebug and panic records use stopped-guest RAM and cross-checked physical reads. Keep all generated files local, including the per-session random seed. Neither probe establishes board execution or a system boot.

## Instrumentation tests

Build the entry slice first. Both fixtures use synthetic targets and have distinct evidence labels.

```sh
bash entry/build_slice.sh "$XNU"
bash adt/build.sh "$XNU" "$UNIXNU_ROOT" --fixtures
python3 -B adt/adt.py
python3 -B adt/run.py --fixture
python3 -B adt/run.py --log-fixture
python3 -B adt/verify_saved.py "$FIXTURE_DIRECTORY"
```

## Headless continuation

With the host reader built, use the same standalone file and plaintext digest to follow the guest after VM startup. These tests pass the kernel's documented -noprogress argument for a zero-sized video surface. The counter frequency is read separately. The continuation uses QEMU instruction counting with idle sleep enabled.

```sh
python3 -B adt/advance.py --kernel "$KERNEL" --sha256 "$SHA256"
python3 -B adt/verify_advance.py "$DIRECT_RESULT" --kernel "$KERNEL" --sha256 "$SHA256"
python3 -B chain/run.py --kernel "$KERNEL" --sha256 "$SHA256" --advance
python3 -B chain/verify_saved.py "$UEFI_RESULT" --kernel "$KERNEL" --sha256 "$SHA256"
```

Each result path is the directory printed when the probe starts. Exit code 2 denotes a captured hold. The current replay checks the specific Image4 stop, the active page table walk, physical and virtual reads, panic arguments and call site. It rejects an unrelated stop. During a failure the independent early entry observation remains in entry_status.

Use chain/run.py with --early-log in place of --advance to stop before arm_vm_init. This shorter firmware run uses real-time TCG and a nominal 1 GHz CPU frequency in its virtual device tree. The equivalent direct-load test is adt/run.py. Neither chain transfers anything to physical hardware.

## Two-root fileset

Follow the [offline recipe](../offline/README.md) to set KERNEL and SHA256. Keep the adjacent native input, kernel.json and summary.json in place. Use the host checker built above. Both commands below currently exit with code 2 after recording a panic. Use the respective directories printed at startup for DIRECT_RESULT and UEFI_RESULT.

```sh
python3 -B adt/advance.py --kernel "$KERNEL" --sha256 "$SHA256" --fileset
python3 -B chain/run.py --kernel "$KERNEL" --sha256 "$SHA256" --fileset
```

To replay without starting a VM, run these checks in the original workspace. The firmware replay also needs the original EFI executable, nonce and firmware. The last test mutates disposable copies to reject false status, a wrong handoff route and inconsistent exception registers.

```sh
python3 -B adt/verify_advance.py "$DIRECT_RESULT" --kernel "$KERNEL" --sha256 "$SHA256"
python3 -B chain/verify_saved.py "$UEFI_RESULT" --kernel "$KERNEL" --sha256 "$SHA256"
python3 -B chain/test_replay.py "$UEFI_RESULT" --kernel "$KERNEL" --sha256 "$SHA256"
```

The loader copies only outer Mach-O segments. XNU performs the runtime fixups. The 16 KiB chain pages differ from the 4 KiB VM pages. During the observed run, a translation fault in IOKit resumed at the next instruction. AppleImage4 subsequently registered its interface and logged its policy. The final data abort in AppleImage4 read address zero before AMFI registration or BSD startup. The verifier checks the exception instruction, saved register arguments, page walks and RAM logs. Successful replay confirms this specific HOLD. It provides no evidence for physical EBS, panel continuity or a mounted root.
