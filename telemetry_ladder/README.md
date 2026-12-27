# Four optical markers

Run from the repository root. The example uses the reviewed ArmVirt twin.
Use an independent candidate review for the expected build label. A label
read from an unknown image cannot identify a build or authenticate its source.

    python3 -B -m telemetry_ladder.test_optical -v
    d=../m1-work/physical-ladder/run-w0aQkyIj/Qemu
    python3 -B -m telemetry_ladder.optical --tile-id 0x41ce6560 \
      --pre "$d/pre.png" --violet "$d/violet.png" \
      --cyan "$d/cyan.png" --post "$d/post.png"
    python3 -B -m telemetry_ladder.optical --tile-id 0x41ce6560 \
      --inspect "$d/cyan.png" --crop 352 252 96 96

Complete mode requires four supplied frames. Single-frame inspection reports
only the supplied marker. A violet marker can persist through a rejected
exit attempt. Neither mode establishes the result of ExitBootServices, frame
timing, device identity, handoff, or kernel execution.

| Border | Decoded payload | Marker in the reviewed code |
| --- | --- | --- |
| Green | Initial stage 1 | First paint |
| Violet | Same stage 1 | Border change before the exit attempt |
| Cyan | Same stage 1 | Border change on the post-return path |
| Orange | New stage 2 | Final full rewrite |

Only orange supplies post registers. In complete mode all three copies of
the stage-1 record must agree exactly. The decoder uses the existing raster
reader, projection, trailer, CRC, label and pre/post consistency checks.
No missing bit, corner, candidate ID or intermediate frame is inferred.

For each image, use a raw raster rectangle (x y width height) with
--pre-crop, --violet-crop, --cyan-crop or --post-crop. Perspective views
use --pre-quad and the equivalent per-frame options, with eight outer-edge
coordinates in top-left, top-right, bottom-right, bottom-left order. The
blue locator must be at the top left in stored raster orientation. Single
inspection uses --crop or --quad. No EXIF rotation is applied.

Centered 96x96 tiles on known lossless PPM/PNG captures and raw ArmVirt
800x600 BGRX frames are checked pixel by pixel. Photos and projected crops
are sampled at multiple points in each of the 256 modules and along the
outer edges. All sampled colors and bits must agree within each module.
Photographic sampling cannot rule out damage between points or confirm
that an interrupted update was never visible. Treat unclear or missing
frames as incomplete evidence. The dark/blur and perspective tests use
in-memory sampling functions on real guest frames.

## Photographic limits

A photo must resolve the blue locator and the whole border in one exposure.
Each sampled payload module must be gray within a spread of 95 levels
(exclusive). The reader requires at least 19 dark and 19 light modules.
It uses the median per channel of each group as black and white references.
All three channels need a separation of at least 75 levels on an 8-bit scale.
Each border or locator sample must have at least 48 levels of chroma.
Both the hue and the channels normalized to the same tile's black and white
must match the same palette entry within 0.20 per channel. Clipping, heavy
color casts, blur and uneven lighting may render a photo unreadable. The
thresholds apply to the decoder. Physical camera performance is unmeasured.

Both green and violet carry the same payload. Mixing 57% green with 43%
violet gives a border near RGB (76,145,146) whose hue alone resembles cyan.
The sampled reader now rejects that combination against the tile's own
contrast. Regression tests sweep the archived frames at one-percent steps
in code values, with a power-law blend and under a simulated color cast.
A blend near an endpoint may still look like that endpoint. Treat mixed or
uncertain frames as inconclusive even if a marker is readable. The reader
cannot determine exposure time, prove a firmware return or distinguish a
stopped display from a stopped CPU.

The test archives default to run-FemzbjAV and run-w0aQkyIj under the local
m1-work directory. Set LADDER_VM and LADDER_TWIN to other reviewed run
directories for the same layouts. Tests validate capture hashes against
the saved reports and never start a guest.

## Coded borders and DAIF samples

Use `telemetry_ladder.phase` for the variant generated with `--phase`.
The original uniform violet and cyan borders fail its pair checks. The
green and orange endpoints retain the original layout. Obtain the expected
tile ID independently from the local review for the executable being assessed.

| Marker | Interior | Additional observation |
| --- | --- | --- |
| Green | Stage 1 | DAIF sampled before the first paint |
| Violet | Same stage 1 | DAIF sampled by Worker after the last map checks and before drawing violet |
| Cyan | Same stage 1 | DAIF sampled after successful return and retention checks, before drawing cyan |
| Orange | Stage 2 | Reuses the DAIF sample encoded on cyan |

The upper and lower edges read left to right. Both vertical sides read
top to bottom. Positions 1 through 12 on each edge encode the same six
bits, most significant first. White then black means one. Black then
white means zero. The high two bits are 01 for violet or 10 for cyan.
The low four give DAIF bits 9 through 6. All four copies, the remaining
11 colored cells and the blue origin must agree with the layout. A missing
or damaged pair fails the frame. Cyan requires both I and F set. The
reader also checks the original interior CRC, trailer, stage and build ID.

### Replay the recorded ArmVirt frames

Run from the repository root on the capture host. This reads the saved
files without starting a guest. Either PNG or BGRX is supported. Each
exact frame requires all 9,216 pixels of the centered 96 by 96 tile on an
800 by 600 screen. Full mode requires all four frames in order, equal
stage 1 payloads, stable CPU and counter values and matching cyan and
orange DAIF. The two early DAIF samples may differ.

```sh
export PHASE_TWIN=../m1-work/physical-ladder/run-ttVqGqkr
d="$PHASE_TWIN/Qemu"
python3 -B -m telemetry_ladder.phase --tile-id 0x4195fe1e \
    --pre "$d/pre.png" --violet "$d/violet.png" \
    --cyan "$d/cyan.png" --post "$d/post.png"
python3 -B -m telemetry_ladder.phase --tile-id 0x4195fe1e --inspect "$d/returned.bgrx"
python3 -B -m unittest telemetry_ladder.test_phase telemetry_ladder.test_optical
```

The archived twin gives violet code 0x18 (DAIF 0x200) and cyan code
0x2b (DAIF 0x2c0). Its capture at the return instruction still shows
violet. The recorded-twin test checks both file formats, capture hashes
in `review.json`, the final Worker sample in `final_daif.bin` and the
pre, cyan and post records. These observations apply to ArmVirt only.

### Single-frame camera diagnostics

Keep the original recording. For any available frame, retain its frame
number, timestamps, file hashes and the lossless PNG export. Avoid scaling,
color adjustment, automatic rotation and compression through a messenger.
Use the four outer corners of the complete tile in raw raster coordinates,
starting at the blue corner and continuing clockwise. Preserve inconclusive
and mixed frames. The violet interval has no programmed dwell.

```sh
python3 -B -m telemetry_ladder.phase --tile-id "$REVIEWED_ID" \
    --diagnose "$FRAME_PNG" --quad "$X0" "$Y0" "$X1" "$Y1" "$X2" "$Y2" "$X3" "$Y3"
```

The diagnostic checks all 25 pixels in each of 256 disjoint center samples.
A dark module needs all channels below 160 and a light module above 220.
PNG checks include contrast, color references, complementary pairs and
agreement across sides. Blur, clipping, color shifts or mixed exposures
can leave the frame undecodable. Any one center sample can miss a partial
write along a module edge. A diagnostic cannot enter the exact sequence.

The sole JPEG calibration input is the already measured green image for
0xd6d0b980. Set `OLD_PANEL` to that file and export `OLD_PANEL_SHA256` from
the original local archive, including the camera trailer. With no digest,
the calibration path refuses JPEG input. The test reads `independent.json`
beside that image and accepts extra four-corner sets in `OLD_PANEL_QUADS`
as a JSON array. This green-only control has no phase information.

```sh
python3 -B -m telemetry_ladder.phase --tile-id 0xd6d0b980 \
    --diagnose "$OLD_PANEL" --quad $GREEN_QUAD
```

The reader leaves `daif_at_exit_call` unknown and physical handoff on
HOLD. A frame describes visible pixels only. A violet frame may persist
on an exit error or a later stop. Missing cyan or orange cannot identify
a failed check or distinguish a stopped display from a stopped CPU.
Optical data alone cannot prove the EBS result, final readback, kernel
entry, device identity or a successful boot.

## Reading a photographed phase border

Read the complete camera file at its original dimensions. Supply the SHA-256
from a separately retained receipt and the outer corners in TL, TR, BR, BL
order. The decoder does not take a candidate ID or an expected color.

```sh
python3 -B -m telemetry_ladder.camera_code "$CAMERA_FILE" \
    --sha256 "$CAMERA_SHA256" --quad $CAMERA_QUAD
python3 -B -m unittest telemetry_ladder.test_camera_code
```

Compare the resulting label with the independently reviewed PE and keep the
file and its digest private. The reader requires four matching complementary
edge codes, a dominant brightness gap per side, separation in all three
channels, the locator and corner colors, and a valid interior CRC. Inspect
the sample point in the returned record. A violet border carries a new
DAIF reading around an older green payload. A poor exposure, partial write
or imprecise quad may be rejected. Shifting a quad tests sensitivity within
one image and does not produce independent camera observations. The criteria
were calibrated using one photographed violet tile. They cannot establish
exposure timing, the execution point after drawing or an exit status.

## Reading the OS entry profile

Use the explicitly separate `takeover` reader. Supply the independently
reviewed image ID and original camera receipt. The camera mode reads one
complete static file. It does not substitute a reference image or repair
uncertain modules.

```sh
python3 -B -m telemetry_ladder.takeover --inspect "$P/Qemu/post.png" --tile-id "$TWIN_ID"
python3 -B -m telemetry_ladder.takeover --camera "$CAMERA_FILE" --sha256 "$CAMERA_SHA256" \
    --quad $CAMERA_QUAD --tile-id "$BOARD_ID"
```

For a valid orange frame, `return_daif` comes from four repetitions on the
outer strips. Each encodes 11 followed by the four bits captured before the
OS changed its mask. The later value in `post.daif` must be 0x3c0 and is
checked with the interior CRC. The border uses complementary pairs and
side agreement independently of that CRC. The earlier phase reader cannot
validate a coded orange frame. No post-exit value can be recovered from a
violet frame.
