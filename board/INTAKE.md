# OPD2511 observations

Run from the local WSL build-ci checkout with the archived inputs installed.

```sh
python3 -B board/intake.py
python3 -B -m unittest discover -s board -v
```

The first command verifies source hashes, replays the B8 GOP and all 111 descriptors through the original B28 `OpdMapHash`, `B22FrameOk` and `B25Region`, then replays the B25 query transcript. Only numeric metadata reaches the C process. The B8 access status stays HOLD. B19 observed a single restored pixel near the lower right. B25 recorded pre-EBS visibility at the center. The center region consists of 96 separate 384-byte rows spaced 13,568 bytes apart. The 108 distinct pages were calculated from geometry. Their current mappings and post-EBS visibility remain unknown.

The captured B8 CPU advertises a nonzero GIC system-register feature in ID_AA64PFR0_EL1 bits 27:24. The local EDK2 sources define this mask in MdePkg/Include/AArch64/AArch64.h and apply it in ArmPkg/Library/ArmLib/AArch64/AArch64Lib.c. The GIC distributor revision, redistributor affinities, ownership and actual register access each need separate evidence. Neither GIC range intersects a B8 EFI memory descriptor.

For the first optical observation retain the original frames with the independently expected build label, stage, raw MPIDR_EL1, CNTFRQ_EL0, DAIF and that stage's map fingerprint. A pre-only record can still supply CPU and timer candidates. A map fingerprint cannot establish window ownership. Actual CPU and bus rates are needed separately for the present PE adapter. Never borrow the upstream 24 MHz timebase target, synthetic rates, or QEMU values as board readings.

To check an existing operator-reported OPD2511 observation, supply a JSON result from `telemetry.decode.pair` or a JSON object containing only `pre` with the decoded stage-1 fields. Set the expected 32-bit label independently from the observation. Physical diagnostics use a high nibble of 0xd plus a per-build random 28-bit value. The checker rejects labels from other profiles even if both records and the supplied label agree.

```sh
python3 -B board/intake.py --record "$OBSERVATION_JSON" --tile-id "$EXPECTED_ID" --origin operator-OPD2511
```

The input check consumes decoded metadata. It does not authenticate a photograph, verify the source device, or perform pixel decoding. A mismatch with the captured CPU list or Android DT timer is flagged for review. Neither success nor failure changes physical authorization.

The raw DAIF mask is an integer with only bits 9–6 permitted. Stage 1 samples DAIF **before painting**, before the initial dwell and final memory-map checks. The DAIF value at the ExitBootServices call itself is unknown in either record. Stage 2 requires both IRQ and FIQ masked (0xc0). A missing second record leaves the EBS outcome unknown. The historical B8 value 0x300 belongs to a separate invocation. Records from the earlier tile format lack DAIF and are rejected.
