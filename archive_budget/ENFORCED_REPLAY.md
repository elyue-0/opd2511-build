# Replay the strict standalone ArmVirt observation

The test-6bpxziwq recording stops on entry to arm_vm_init. Both the original
workspace and an empty temporary export of commit
98414657f28b2c417c78432301b478ffb39c2d10 passed the strict offline verifier.
Twelve four-byte observations cover the file-backed 1, 1, 1 initializers at
two C entries through the virtual and physical readers. This result says
nothing about later cs_init decisions, runtime trust, PID 1 or physical boot.

## Smallest recorded inputs

The two SHA-256 manifests contain relative paths below the workspace root.
Their sizes exclude the trusted Git checkout, host tools and separately
supplied standalone kernel.

| Manifest | Files | Bytes | SHA-256 of manifest |
| --- | ---: | ---: | --- |
| New observation | 59 | 1,352,131 | 37f8922627813791ab8dcd8806f09ef77b4e2566c373b8287b8d7ef2408446a6 |
| Existing dependencies | 5 | 3,650,002 | b38d7f5c8bac665c2ec8f3c6c7a6a6270eebffa81bf9752bf767138ea638fb5b |

The new inputs are 56 files named in the pinned trace result, the original
result.json, handoff/run-onexZm/0/esp/EFI/BOOT/BOOTAA64.EFI and that run's
19-byte public nonce. The pinned result digest is
f7c134ec2c4246aef5860a72a14129a7e616827d8d0c4146ae6487b9ff5e5c6f.
Retain the 12 equal sample files as separate regular files. A hard-link
deduplication step invalidates them. No other handoff build outputs are used.

The other five files also appear in the older startup restore set. The 2130
archives provide the ArmVirt firmware in integrated, the executable SecureDT
host checker in prior-traces, and three UniXNU Python files in board-cpu.
The EFI entry lacks the optional PoC trace, so its linker map and Entry.S
are unnecessary. The two earlier M3 traces and their storage fixtures are
independent of this replay.

## Commands

Run from the checkout containing this module on Linux with Python 3.11 or
newer and llvm-nm-22. Set SOURCE to the canonical source workspace with
build-ci below it. Set RESTORED to a separate empty private directory outside
that workspace. Use a trusted Git export containing 9841465 and the current
verifier. KERNEL must name the separately authorized, already available
standalone file outside RESTORED. Its exact SHA-256 is
cfdf60db7c5ddf056f651dfd85c1b7fff9ff85806ac883d7767d6b71b1ee7121.
Use canonical absolute paths throughout. Keep plaintext kernels and key
material out of all archives.

~~~sh
set -euo pipefail
python3 -B -m archive_budget.enforced_replay "$SOURCE" --delta-sums > "$RESTORED/strict.sha256"
python3 -B -m archive_budget.enforced_replay "$SOURCE" --dependency-sums > "$RESTORED/common.sha256"
git archive --prefix=build-ci/ 98414657f28b2c417c78432301b478ffb39c2d10 | tar -xC "$RESTORED"
cut -c67- "$RESTORED/strict.sha256" "$RESTORED/common.sha256" |
    (cd "$SOURCE" && tar -cf - --verbatim-files-from -T -) | tar -xC "$RESTORED"
(cd "$RESTORED" && sha256sum -c strict.sha256 common.sha256)
python3 -B -m archive_budget.enforced_replay "$RESTORED" --kernel "$KERNEL"
OPD_ENFORCED_ARCHIVE="$RESTORED" OPD_ENFORCED_KERNEL="$KERNEL" \
  python3 -B -Werror -m unittest -v archive_budget.test_enforced_replay
~~~

For replay from an existing checkpoint, populate RESTORED with the trusted
checkout and 64 verified members in their original relative locations. Only
the last two commands need to run. Preserve execute permission on
build-ci/adt/out/host/check.

## What is verified

The source report, complete member list and all file digests are pinned.
A private scratch copy rebinds six recorded path strings in result.json,
args.json and platform.json, then updates two dependent hashes. The inverse
must recover the original bytes exactly. Historical paths in serial.log
and EFI debug data are left intact and never used as file locations.

A fresh Python process runs chain/verify_saved.py with the strict requirement.
The observer checks that Python actually reads the restored EFI, firmware,
public marker and pinned external kernel. Only that explicit kernel may
come from the old workspace. The two subprocesses must match the local host
checker and llvm-nm-22 with their full arguments. The observer is an I/O
regression check for trusted code. It cannot sandbox arbitrary native code.

The opt-in recording tests work on fresh private copies. They remove and
modify the declaration, remove, duplicate and reorder C stages, independently
clear TTBR0, TTBR1, TCR and SCTLR at the second stop, alias two otherwise
identical samples and restore the original absolute EFI reference. Register
controls update the private file hash so the translation check must detect
the mismatch. No guest is started.
