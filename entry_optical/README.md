# Board optical evidence

See the [Chinese field checklist](FIELD.md) before any separately authorized experiment.
Everything in this directory is an offline reader. A video result never releases
a hardware hold. Run from the WSL repository root with the original sibling
`m1-work` and DarwinBoot ABI inputs.

## Review and test

```sh
python3 -B -m entry_optical.sequence --candidate d6681808
python3 -B -m entry_optical.sequence --candidate d9f319bc
python3 -B -m entry_optical.calibration /mnt/e/OPD2511/panel-d68e303d-once
python3 -B -m unittest -v entry_optical.test_sequence entry_optical.test_video entry_optical.test_profiles
```

The first two commands bind each locked input manifest, PE digest and machine
code label sites to that candidate. Both use the separately audited cold logger.
They read the board static RAM and exclusion headers pinned by the chosen
manifest. No fallback to another candidate, old photos or VM labels is permitted.

The third command checks both original third-trial JPEGs against their sealed
receipts, then reports the signed hue and relative RGB errors at the sampled
centers. In that archive the cyan border red and the orange border green and blue
channels all violate the original ±0.20 relative test. The black references
were (148,127,137) and (148,125,137) respectively, while several expected zero
channels measured close to zero. This explains the refusal without identifying
a camera setting. If a color channel measures zero, this test requires its black
reference to be at most one sixth of its white reference. Keep the binary finding
separate. Never correct frames to force calibration.

## Framing reference

```sh
python3 -B -m entry_optical.reference --candidate d6681808 > armvirt-reference-d6681808.html
```

Open this self-contained page on a separate display. Its enlarged viewport shows
the original ArmVirt screenshots after verifying both image hashes, their full
tiles and the unchanged outside pixels. The images contain only VM labels.
The HTML does not depend on a network or script. Matching the reference on
a different display does not guarantee the camera will pass on the panel.

## Optional camera check before the experiment

Use the same external camera to record the **two virtual references together**
on a separate screen. Choose one frame where both labels are visible. Record
each tile's outer corners clockwise from its own blue locator, using coordinates
in the stored raster. The following command checks those references only.

```sh
export PYTHONPATH=../round4/a10/deps
python3 -B -m entry_optical.preflight "$SAMPLE" --sha256 "$SAMPLE_SHA256" \
  --reference d6681808 --frame "$FRAME" --orange-quad "${ORANGE[@]}" --yellow-quad "${YELLOW[@]}"
```

Exit 0 returns **ARMVIRT_REFERENCE_EXPOSURE** only for the selected virtual
pair. Exit 2 rejects the sample. For readable frames, look for the black/white
reference RGB medians and the per-channel border and locator deviations, even
when the sample was refused. The reader compares all fields with the original
ArmVirt captures, including the 62.5 MHz clock. No board marker is eligible.
Do not reuse sample coordinates or exposure conclusions unchanged on another
display. This optional check does not consume an experiment or grant permission.

## Original video

Video analysis and the optional AVC test use PyAV. The reviewed local Linux x86-64
CPython 3.12 wheel is `av-19.1.0-cp312-abi3-manylinux_2_28_x86_64.whl` with SHA-256
`11b038fd6a842030fb7d2bc9bb43c1fe3fe57009f98fe7c9ac9a5c26e1c4c190`.
Use the existing local installation when available.

```sh
export PYTHONPATH=../round4/a10/deps
python3 -B -m unittest -v entry_optical.test_sequence entry_optical.test_video entry_optical.test_profiles
# Set VIDEO and VIDEO_SHA256 from the original file and its independent receipt.
# Q holds eight raw raster outer-corner coordinates starting at blue, clockwise.
python3 -B -m entry_optical.video "$VIDEO" --sha256 "$VIDEO_SHA256" \
  --candidate d6681808 --quad "${Q[@]}" --locate
python3 -B -m entry_optical.video "$VIDEO" --sha256 "$VIDEO_SHA256" \
  --candidate d6681808 --quad "${Q[@]}" --interval "$FIRST" "$LAST"
```

The locator returns 3 with **LOCATOR_ONLY** and reports coarse color runs.
It never checks a payload. A strict interval uses inclusive zero-based decoded
frame indices in the same file. Exit 0 means **CALIBRATED_VIDEO_INTERVAL**.
Exit 2 rejects the reading. The stream must be local MP4/MOV, a single AVC or
HEVC video track, up to 8192×4320 pixels or the rotated equivalent, progressive
SDR 8-bit 4:2:0, with tagged BT.709 or 601 matrix and range. Audio is ignored.
The decoder uses the stored raster and applies only a channel conversion.
Coordinates handle quarter turns without resampling and stay fixed throughout.
Keep the original and report, including the chosen interval and quad.

The automated reader uses conservative criteria to bound a short interval
around the transition. Camera timestamps cannot measure the hardware dwell.
At most 600 frames are analyzed within the first 36,000 decoded frames. Each
stable run requires at least eight consecutive frames spanning at least 0.4 s,
with three distinct full RGB raster hashes. This rejects simple repeated stills
but cannot detect an edited recording in general. The selected interval admits
no skipped indices or PTS gap over 1/15 s. Allow up to two mixed orange/yellow
exposures in at most 0.1 s between the last stable orange and first stable yellow.
Mixed frames earn no payload credit. Each stable exposure must pass the older
5×5 center checks, five shifted 9×9 checks, blue locator, calibrated border,
exact ordered payload, trailer and CRC. The orange border has four independent
complementary words. Yellow has 59 uniformly colored border cells. CRC covers
only the first 22 payload bytes in each tile. No expected color, tag or bit
repairs an observation.

The logger checks the old orange corners after translation is disabled. It reads
back each of 9,216 writes with a barrier, at 13,568 bytes per row starting at
0xfd6e99c0. The 96 rows touch 108 distinct 4 KiB pages. CPU readback does not
establish DPU scanout. The old B19 sample covered 16 other pages and the third
trial retained firmware translation. A valid yellow x25 must imply the reviewed
kernel offset, argument placement, 2 MiB allocation alignment, and full span
inside one allowed static bank. Real firmware allocations and the final map
remain outside this optical check.

[OPD2511 panel and touch inventory](panel/README.md) records the independent hardware checks and remaining dependencies.

## Single-frame diagnostics

The locator also recognizes coarse green, violet, cyan and mixed early colors.
These observations are excluded from a strict orange-to-yellow interval.
Use one original frame to preserve evidence of an incomplete or interrupted run.

```sh
python3 -B -m entry_optical.diagnose "$VIDEO" --sha256 "$VIDEO_SHA256" \
  --candidate d6681808 --quad "${Q[@]}" --frame "$INDEX"
```

Exit 3 with **FRAME_DIAGNOSTIC_ONLY** always retains the hardware hold, even
for a complete yellow reading. Exit 2 rejects the source or geometry. The edge
map shows the 60 outer centers. Each hue requires agreement of 25 raw pixels.
A question mark includes monochrome code bits, mixed pixels and unknown colors.
The two halves of the 96-pixel tile span x=1648..1695 and x=1696..1743 in the
historical GOP. A difference does not identify a physical display route, a CPU
fault or its timing. Never merge partial frames. For older coded markers the
separate **BINARY_ONLY** result retains internally consistent readings when the
original color calibration refuses them. It never enters an accepted interval.
