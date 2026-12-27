# OPD2511 panel return observation

This optional derivative of the pinned B28 observer changes only the existing
96 by 96 center tile. It contains no kernel or partition operations. The local
build produces separate board and ArmVirt files. An offline review never
authorizes a device attempt. Each physical attempt requires a new decision
for that exact file. Do not reuse the first observation's approval.

The green record precedes the final memory map. After the last gates, a direct
violet border update tests the existing mapping before the sole exit attempt.
There is no deliberate violet dwell. A camera might miss the entire interval.
On failure before an exit attempt the original B28 restoration path can run.
After any attempt the app never returns to boot services.

A successful return must pass the retained-image, stack and architecture
checks, including masked IRQ and FIQ, before a cyan border can appear. If the
old DAIF sample of 0x300 persists it cannot pass this gate. No post-return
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
