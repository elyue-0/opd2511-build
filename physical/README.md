# OPD2511 optical observation

This directory builds a local UEFI diagnostic for the first board observation. The two executables have different CPU and GOP profiles. Only the ArmVirt profile has executed the accepted path. No code here transfers an executable to a device. A physical attempt requires separate owner approval tied to the exact board executable. Keep the output in the private workspace.

## Reproduce from the WSL checkout

Run at the repository root with the original B28 workspace, EDK2 CLANGPDB toolchain, QEMU, LLVM 22, GCC and the existing board archives. Each build creates a new directory and labels. Use the paths printed at the start of the two builds as OBS and PANEL.

```sh
python3 -B observation/run.py
bash physical/build.sh
python3 -B physical/panel.py "$PANEL"
bash physical/recheck.sh "$PANEL" "$OBS"
```

The first command runs two instrumented, diskless ArmVirt guests. The valid key path retains the first tile after EBS for three seconds before the change. A deliberately invalid map key is used only in a different VM executable. It must be rejected without the second write. QMP captures raw EFI descriptors, the optical record, terminal PC, registers and scanout. The verifier compares those observations with the linked executable and both memory map fingerprints.

The second command builds the board and ArmVirt pair. The third runs both **in ArmVirt only**. The board executable must emit the wrong-CPU message and return before entering the diagnostic. The ArmVirt executable exercises the two images with the shorter timing. The last command replays both groups without starting a VM, runs the C pixel tests against host buffers, tests the optical reader and checks [historical board inputs](../board/INTAKE.md). The board screen in the host test is synthetic.

Use the exact Board entry in PANEL/review.json for the binary SHA-256 and labels.board for the optical ID. The ID is a random 28-bit build label with a profile prefix. A CRC or a label does not authenticate a capture. Prefixes 0x1 and 0x4 belong to ArmVirt, 0xd belongs to the board build. Old B28 launch packages and approvals do not apply.

## What the board candidate can show

The original B28 checks still cover the CPU, image, map, translations, stack, screen and exact center rectangle. The app uses 48 temporary EFI pages, a pre-EBS GOP blit and at most one ExitBootServices call with the final map key. It loads no kernel, requires no disk and has no partition or firmware update path. The first map is saved before the allocation. The green border identifies the initial record. The initial display lasts approximately 10 seconds.

After EBS success the diagnostic checks the retained pixels and architectural state, including masked IRQ and FIQ, before sampling the second DAIF. The post-EBS dwell is approximately 50 ms instead of the prior 10 seconds. This reduces the interval in which success would remain invisible. A fresh recheck precedes the orange-border direct write. Each of the 9,216 write calls targets the previously screened 96 by 96 region and preserves the fourth byte. Some RGB values are identical across stages. A readback cannot establish that an identical-value store reached the panel.

The candidate parks after an EBS attempt. A blank display, watchdog reset or hang and the need for manual restart remain possible. A missing second frame cannot distinguish an EBS failure from a later stop or loss of scanout. An orange frame only supports progress into the post-EBS display path, without proving that the final readback passed. Neither frame proves live window ownership, XNU entry or successful Android return. There is no automatic retry.

## Read existing photographs

Preserve the original continuous recording and individual frames. For the 3392 by 2400 panel the center tile starts at (1648,1152). A close view with at least 96 camera pixels per tile side is preferable. The reader rejects sides below 64 pixels. Keep all four corners visible. The blue module marks the origin. Supply the four **outer** corners in clockwise order starting there, using raw raster coordinates. WSL uses GdkPixbuf for JPEG and PNG and a strict P6 reader for PPM. Uncertain samples, mixed labels and wrong phase order are rejected.

This example checks the saved virtual screens. It never supplies them as board evidence.

```sh
EXPECTED=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["labels"]["virt"])' "$PANEL/review.json")
python3 -B -m telemetry.optical --tile-id "$EXPECTED" \
    --pre "$PANEL/Qemu/pre.png" --pre-quad 352 252 448 252 448 348 352 348 \
    --post "$PANEL/Qemu/post.png" --post-quad 352 252 448 252 448 348 352 348
```

A pre-only capture omits both post options. Preserve the raw output even if a measured value conflicts with the historical profile. The [board intake checker](../board/INTAKE.md) reports such conflicts for review. The internal counter frequency cannot supply missing CPU or bus clocks.

## Independent XNU boundary audit

For a saved XNU scanout chain with an explicit reservation, use its exact kernel and digest. This replays the original checks before validating the sampled mappings after the page table switch. It does not run the panel diagnostic.

```sh
python3 -B offline/vm_aperture.py "$CHAIN" --kernel "$KERNEL" --sha256 "$SHA256"
python3 -B offline/test_vm_aperture.py --chain "$CHAIN"
```

## Locate an observed ArmVirt stop

The trace runner copies only the saved QEMU executables, mode headers and linker maps into a fresh workspace. It uses hardware breakpoints on the virtual CPU. It preserves the original capture and needs no new board run. Set TRACE to the directory it prints.

```sh
python3 -B observation/trace.py "$OBS"
python3 -B observation/trace.py --replay "$TRACE"
python3 -B observation/test_trace.py "$TRACE"
python3 -B observation/trace.py --locate "$TRACE/0" --through EBS.call
python3 -B observation/trace.py --locate "$TRACE/0" --through EBS.return
python3 -B observation/trace.py --locate "$TRACE/1" --through EBS.return
```

The prefix through the call leaves the return value unknown. At return the accepted and invalid-key guests both retain their green image. In the accepted guest, the first six stores touch unchanged locator pixels. The seventh store changes the image. A green frame alone therefore identifies neither the EBS return code nor the last instruction executed on the tablet. The [stage 1 checker](../board/PRE_SAMPLE.md) can consume the pre-EBS fields separately.
