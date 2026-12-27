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
