# Full-size XNU console on virtual RAM

**The 3392 × 2400 virtual display reached readable XNU text.** The second observation decoded 63,600 character cells directly from the virtual pixels. Every cell matched the live kernel character buffer. The first 98 rows were occupied, 96 distinct lines of at least 24 characters appeared in the kernel message ring and the inverse cursor was at column 0, row 98. The CPU stopped at entry to the standalone Image4 panic. Its format, file, line 592, direct branch and caller were read separately. The capture precedes printing that panic.

This is an isolated, direct TCG guest using the complete [delayed-stack standalone](../bootstrap_trace/STRICT_PAIR.md) from run 52161155235. It has no EFI, device passthrough, disk, network, fileset or recovery volume. The guest uses the [historical tablet dimensions](../trial4/README.md), a QEMU ADT and synthetic input pixels. These results say nothing about continued physical scanout, DPU or SMMU programming, active display mode, touch, GPU acceleration, desktop or physical exception handling. Physical handoff stays on hold.

## Geometry and timing

The archived GOP, device tree reservation and fourth diagnostic's linked tile arithmetic agree. The [input adapter](panel_guest.py) uses their geometry only. The verified QEMU fw_cfg helper retains its instruction bytes. Only the descriptor and boot_args literal differ from the [800 × 600 control](RAMFB.md). The synthetic orange center is a plain rectangle with no encoded payload.

| Bound | Value |
| --- | --- |
| Virtual frame PA range | [0xfc800000, 0xfe70e000) |
| Width, height and pitch | 3,392 × 2,400 BGRX, 13,568 bytes per row |
| Visible bytes | 32,563,200, exactly 7,950 4 KiB pages |
| Extra reserved range excluded from mappings | [0xfe70e000, 0xff300000), 12,525,568 bytes |
| Kernel PA and argument PA | 0x886004000 and 0x887a20000 |
| [Store run](observations/panel-run-01.json) | 38 stops, virtual base 0xfffffff04f200000 |
| [Console run](observations/panel-run-02.json) | 40 stops, virtual base 0xfffffff027c00000 |

Both observations resolved the returned VA independently. The observer checked all 18 cold stops, including stack bank and vector transitions. It scanned both translation roots and rejected partial or duplicate frame aliases, wrong page attributes, block aliases and any mapping into the extra reservation. An intermediate sample after the first store intentionally expects exactly one page. The walk checks sampled states only.

* Before MMU enable the debugger could read the physical marker. Immediately after the synchronized switch, that raw numeric VA returned E14. No frame mapping was present at arm_init, at arm_vm_init return, or before the mapping call inside _initialize_screen. The host still saw the original raster. A retained marker cannot be treated as evidence of guest access.
* The return from _ml_io_map_unmappable was the first synchronized return where the observer checked the entire mapping and sampled the new alias. Publication to _vinfo followed. Never use either observed VA as a constant.
* At _gc_enable the virtual scanout still matched all original pixels. A hardware watchpoint on the center rectangle's first word stopped at the same STP in both runs. One step changed exactly the 32 bytes starting at offset 15,636,928. All other bytes in both frames were unchanged across this step.
* The second guest continued to _vc_paint_char and then _panic. The [decoder](panel_console.py) compared XNU's live ISO font and character backing store with a complete physical raster and the QMP PPM readout. The virtual device printed a missing vgabios-ramfb.bin warning on both runs. The measured QEMU RAM and the displayed RGB channels agreed at all five and six raster samples respectively.

The separate [recovery experiment](../policy_restore/DELAYED_RECOVERY.md) follows a different path with AppleImage4, AMFI and APFS. This full-size text capture does not include that path. It cannot show user space.

## Replay

Use the integrated WSL checkout with the local archived board observations, chain/test-gsws3hdj and independently recovered standalone kernel. D holds the two direct captures. These commands only replay existing evidence.

~~~sh
K=../m1-work/enforced/52161155235/mach.opd2511.standalone
python3 -B -m source_checks.panel_trace "$D/run-01" --kernel "$K" \
  --replay eaa158cefb41d9841d7ef049945fbdc0952ab91ffb32bcf21bcfd40c3f1d8955
python3 -B -m source_checks.panel_trace "$D/run-02" --console --kernel "$K" \
  --replay f0cf69cca86c27a7297b0f08fb22ca34b79604fb3f274e588ca0cf524b5fec14
OPD_PANEL_RUNS="$D" OPD_PANEL_KERNEL="$K" OPD_RAMFB_RUNS=../round4/a04/fb-early \
  OPD_SOURCE_CHAIN=chain python3 -B -O -Werror -m unittest -v source_checks.test_panel_trace source_checks.test_ramfb
~~~

Fresh direct runs require a new directory, QEMU with the pinned digest and a private cgroup with MemoryMax=1024M and MemorySwapMax=0. Observed peaks were 656,588,800 and 648,568,832 bytes. The 34 GiB sparse address space permits high physical addresses in QEMU without allocating that amount of host memory. The observer does not modify guest registers, instructions or RAM.
