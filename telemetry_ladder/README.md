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
