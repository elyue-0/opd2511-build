# OPD2511 panel return observation

This optional derivative of the pinned B28 observer confines display writes
to the existing 96 by 96 center tile. It contains no kernel or partition operations. The local
build produces separate board and ArmVirt files. An offline review never
authorizes a device attempt. Each physical attempt requires a new decision
for that exact file. Do not reuse the first observation's approval.

The green record precedes the final memory map. After the last gates, a direct
violet border update tests the existing mapping before the sole exit attempt.
There is no deliberate violet dwell. A camera might miss the entire interval.
On failure before an exit attempt the original B28 restoration path can run.
After any attempt the app never returns to boot services.

All profiles require the retained image, stack and architecture checks,
including masked IRQ and FIQ, before a cyan border can appear. In the
original and passive phase profiles, a DAIF of 0x300 persisting until the
check prohibits that update. The OS entry profile below takes its own
exception mask after observing a successful return. No post-return
frame is guaranteed. Cyan keeps the original payload for about one second.
Only the orange frame carries the second sample. Even a complete image
cannot prove final readback or the absence of a later fault. A violet image
can also persist on an exit error. A hang requiring manual restart, a reset
or loss of scanout is possible. See the [optical decoder](../telemetry_ladder/README.md).

## Offline review

Run at the repository root on the original WSL build host. Each build uses
a fresh work directory and two new random optical labels. Supply the printed
directory as P. Nothing in this flow sends the binaries to a device.

```sh
bash physical_ladder/build.sh
python3 -B physical_ladder/capture_pair.py "$P"
python3 -B physical_ladder/review.py "$P"
python3 -B physical_ladder/test_pair.py "$P"
python3 -B physical_ladder/exit_paths.py "$P" --sha256 "$REVIEWED_BOARD_SHA256"
```

The path audit binds the reviewed CLANGPDB layout and normal ABI returns.
It cannot predict external firmware behavior. The board file takes only the
wrong-CPU path in ArmVirt. The twin's captures and the independent fault
injections in `ebs_ladder/` are virtual evidence only. Board-profile builds
exclude both the injection logic and emulator-only output.

## Coded phase build

Use `bash physical_ladder/build.sh --phase` for the coded variant. Use the
same capture and review sequence as above. Also run the host controls and
the decoder against that build's saved ArmVirt images.

```sh
python3 -B physical_ladder/test_phase_host.py
PHASE_TWIN="$P" python3 -B -m unittest telemetry_ladder.test_phase \
    telemetry_ladder.test_camera_code telemetry_ladder.test_optical
```

The four complementary strips encode the phase and the four DAIF bits.
Violet samples the worker before drawing. Cyan samples after the retained
image and masked-interrupt checks. Neither sample is the first instruction
at the firmware return. Both strips preserve the earlier interior record.

The board application has no automatic restart. A pre-exit failure may
restore the previous tile and print a hold line. After an exit attempt the
error path and the successful last marker both end in a local WFE loop.
A visible violet frame might be stale. Its persistence and the time of a
host USB disconnect cannot identify the terminal branch. Re-entry into
Android is a separate, manually observed event.

## OS entry sample

`bash physical_ladder/build.sh --takeover --release` selects a separate
diagnostic. Each build has fresh labels. Run the same capture, replay,
path review and rejection tests above, then check the return sample.

```sh
python3 -B physical_ladder/test_entry_host.py
python3 -B physical_ladder/rebuild.py "$P"
TAKEOVER_TWIN="$P" python3 -B -m unittest telemetry_ladder.test_takeover
```

On the sole exit call the first return instruction reads DAIF. The next
instruction tests the full status in x0. Any error ends in the original
terminal hold. Only after success does the app execute the first exception
masking operation used by [DarwinEnter](../handoff/darwin/Entry.S), followed by
ISB. It never enters DarwinEnter or a kernel. All original post-exit guards
run. This profile also requires an exact 0x3c0 at the retention check.
A raw value of 0x300 could therefore reach a later marker on this profile.
It would not prove the state of any earlier run.

The first 280 observation bytes retain their layout. One aligned 8-byte RAM
field after them holds the original sample. The orange border repeats its four
DAIF bits in four complementary codes with prefix 11. Its stage-2 interior
still carries the later 0x3c0. Only the interior is covered by the original
CRC. The optical reader requires agreement of all four coded edges. Cyan
reports retention only. A violet frame may still persist if firmware has
stopped updating the panel or any earlier step did not finish.

The release step uses EDK2 GenFw on the newly built board application only.
The checker accounts for every changed byte in the PE debug directory and
CodeView data and validates the original PDBs. Rebuilding in an independent
directory must reproduce every release byte. The ArmVirt twin retains its
own debug pathname for loader tracing. Replay compares all other bytes
after checking both PDB identities. No tool in this directory sends an
image to hardware or schedules a restart.
