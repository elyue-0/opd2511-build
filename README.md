# OPD2511 arm64e XNU bring-up

**2026-12-28 · [Strict recovery capture](policy_restore/MEASURED.md).** The new ArmVirt kernel mounted APFS and devfs. Three launchd trust queries missed, MAC returned EPERM and the loader returned LOAD_FAILURE. PID 1 stopped at EL1 before the observed path could reach dyld. M3 remains on hold.

**2026-12-27 · [Fourth physical trial / 第四次真机实验](trial4/README.md).** A single D6681808 / B6681808 transport and an external recording support real XNU cold entry after bootstrap table checks. The diagnostic intentionally stops before MMU enable and arm_init. The original RGB calibration failed. Two retrospective readers agree on the packets. Android returned with matching selected hashes and GPT endpoints. No additional physical attempt is authorized.

The development branch uses the original B42 sources at f7c51ab62e29886ec230e2493fc509680a3e8a8a. The diskless configuration targets early kernel entry. It leaves UFS, boot slot changes, persistent panic logging, the GPU add-on and the legacy display out of the kernel. The project keeps the temporary diagnostic transport outside Git and provides no flashing path. Physical boot, partition writes and persistent firmware changes each require separate owner approval.

The [UEFI display test](adt/README.md#uefi-text-console-and-high-memory) checks framebuffer takeover, XNU text and first-thread stack alignment. The [board checks](board/README.md) exercise one-core and eight-core metadata with explicit simulated inputs. The historical memory intersection establishes geometry only. Physical handoff stays on hold.

The [optical observation](physical/README.md) uses the B28 center region for an offline-compiled board diagnostic and separately tested ArmVirt executables. It records CPU affinity, the architectural counter frequency, interrupt masks and map fingerprints. The third physical trial demonstrated both EFI phases without XNU. The fourth added a separate kernel record. The [coded panel observer](physical_ladder/README.md) separates the last pre-exit sample from the post-return checks. A persistent pre-exit image cannot establish firmware success or failure.

The [stage 1 check](board/PRE_SAMPLE.md) tests observed CPU affinity and counter frequency without guessing other clock values. Compare the [two XNU timebase profiles](adt/README.md#counter-and-timer-evidence), the [isolated GICv3 timer test](timer/README.md) and the [ArmVirt EBS trace](physical/README.md#locate-an-observed-armvirt-stop) separately.

## Build and check the kernel

[Strict-policy native builds](build_replay/enforced/README.md) use a clean Apple toolchain job. The three enforcement variables must initialize to 1, 1, 1. Applying library validation to every process is a conservative research choice and may change compatibility. The historical entry kernels remain separate. A successful link cannot establish that the recovery system has an authorized trust cache or that PID 1 runs. Compare the [two real ArmVirt traces](pid1_trace/TRACE_PAIR.md).

The OPD2511 arm64e XNU build workflow runs on changes to m1, peripherals or its own workflow. It verifies the Apple compiler and reuses a sealed base of B35 through B42 inputs. The corecrypto provider is built separately from pinned sources. Inspect the individual M1_RESULT rows, build exit status, undefined symbol set, required providers and Mach-O audit. Check the four separate Apple peripheral compilations independently.

The standalone executable has its own threaded rebases. The collection input requires a separate prelink step before it can run past arm_init. See the [private fileset experiment](offline/README.md) and [QEMU replay instructions](adt/README.md). The [ArmVirt RAMDisk runs](platform_lab/README.md#apfs-and-bsd-init-in-armvirt) reach a mounted APFS recovery volume. The [historical lookup trace](trust_inputs/) records three misses per executable with two interleaved MAC denials. No EL0 execution of recovery launchd has been observed.

The link artifact contains logs, the input fingerprint, a JSON result and encrypted binaries. Keep the recipient key outside this repository. Verify the artifact ZIP against its GitHub digest and set ARCHIVE, REVISION and SHA256 to the local archive, build commit and plaintext standalone SHA-256 in that job's log. From the build-ci root in the existing WSL workspace run

```sh
(cd m1 && python3 -B -m unittest)
PRIVATE_RUN=$(mktemp -d ../m1-work/import-XXXXXXXX)
KERNEL="$PRIVATE_RUN/mach.opd2511.standalone"
python3 -B m1/import_kernel.py "$ARCHIVE" ../m1-work/private/recipient.key "$KERNEL" \
  --mode standalone --revision "$REVISION" --expected "$SHA256"
python3 -B entry/entry.py --kernel "$KERNEL" --sha256 "$SHA256" --arm-init
python3 -B entry/verify_saved.py "$ENTRY_EVIDENCE_DIR" --kernel "$KERNEL" --sha256 "$SHA256"
python3 -B chain/run.py --kernel "$KERNEL" --sha256 "$SHA256"
```

Use the evidence directory printed by the entry test for ENTRY_EVIDENCE_DIR. The importer refuses existing outputs. The entry test directly sets initial x0 and PC in an isolated QEMU guest. The chain test instead boots ArmVirt firmware with a temporary read-only virtual ESP. It checks the loaded bytes before ExitBootServices and at the actual kernel entry. Both stop before the first C instruction and use minimal boot arguments without a device tree.

## Local regression tests

The inherited B28 package, DarwinBoot sources, built EDK2 ArmVirt firmware, B31 compiler, B33 workspace, upstream checkouts, LLVM 22, QEMU AArch64 and private capture files live outside Git. From the same directory run

```sh
UNI=../b33-xnu-work/b33-49gdmrso/UniXNU
python3 -B m1/verify_sources.py "$UNI" ../upstream-references/canoe-kernel \
  "$UNI/.cache/xnu-work" ../m1-work/ArmCpu "$NEW_SOURCE_DIR"
cmp m1/derived.json "$NEW_SOURCE_DIR/derived.json"
bash entry/build_slice.sh "$NEW_SOURCE_DIR/xnu"
python3 -B entry/entry.py --fixture --arm-init
python3 -B entry/entry.py --fixture --negative
python3 -B chain/run.py --fixture
bash handoff/build.sh
python3 -B handoff/observe.py "$HANDOFF_DIR"
python3 -B handoff/verify_saved.py "$HANDOFF_DIR"
```

Choose a new directory for NEW_SOURCE_DIR. Use the first line from handoff/build.sh for HANDOFF_DIR. The startup fixture has synthetic storage and a C entry sentinel. The separate handoff test uses a RAM receiver and a wrong-map-key control. Neither supplies evidence of physical EBS or panel continuity.

The scripts offline/board_evidence.py, offline/touch_evidence.py and offline/gpu_evidence.py inspect local captures. The overlay/test.py regression inside offline uses process memory only. Its candidate storage limit change is excluded from M1. The offline/wsl_objects.py cross-compile returns a failure if any B42 unit cannot compile with the local compiler. The Apple toolchain remains authoritative for the target ABI.

See [early logs and headless continuation](adt/README.md) for tests that supply a virtual device tree and execute kernel C code past the initial MMU transition. Run offline/check_fixups.py with the standalone and collection paths in that order to compare each linker's representation of the kernel pointers.
