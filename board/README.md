# OPD2511 offline DT audit

Run in WSL from the build-ci checkout with Python 3.11+, dtc and Clang 22.

```sh
mkdir -p ../m1-work/board-audit
python3 -B board/audit.py > ../m1-work/board-audit/report.json
python3 -B -m unittest discover -s board -v
```

The default workspace is the checkout's parent. The script needs the existing B8, B29 and Phase 0 summaries, pinned B33 generator, upstream board checkout and verified M1 tree at `m1-work/check4`. Use `--workspace` or `--derived` to select relocated inputs. The test suite uses the default paths. File hashes are in `sources.json`. No capture files or generated ADTs are stored in this directory.

A zero exit status means the pinned failures were reproduced and the controls behaved as expected. Physical handoff stays on **HOLD**. The audit performs no device, firmware or network operations.

* The B8 projection contains only the recorded Android memory tuples. UniXNU rejects both the raw and adjacent-merged forms before CPU conversion. These tuples cannot establish post-EBS ownership.
* The separate hardware-only ADT comes from the OPD2513-derived reference DTS. The checker translates GIC ranges like ArmCpu.cpp, verifies the explicit stride against B29, and distinguishes GIC interrupt cells from the virtual timer interrupt. Frame capacity does not establish GICR_TYPER affinity or access.
* The host probe compiles pinned SecureDT and pe_identify_machine.c lines 16–226. The host argument reader supplies the reference timebase-hz setting. UBSan checks the divide at line 198. A control supplies synthetic clock properties in memory only. Neither run determines whether arm64 traps.
* CPU node suffixes come from the Phase 0 summary. The all-CPU metadata check models the BCM2837 fallback in machine_routines.c lines 107–108, 1310, 1351–1354 and 1584–1585. E/P are scheduler labels. Boot affinity, real counter frequency and interrupt delivery remain unknown.

## In-memory adapter

```sh
python3 -B board/adapter.py --chain chain/test-3lps1kvb > ../m1-work/board-audit/adapter.json
```

The adapter runs a host experiment with explicit input records. It reuses `physical.check.simulated` to verify a captured QEMU allocation including the prefix and tail. Only the allocation is projected into the test DRAM span. The kernel window excludes the 16 KiB prefix. The suite uses the local archives `chain/test-3lps1kvb` and `chain/test-tcqsiu_y` for positive and missing-reservation cases.

The CLI uses synthetic clocks and MPIDR, B29 GIC geometry and the reference 6+2 policy. The Python entry point `adapter.build` requires those inputs explicitly. Single-core mode retains the selected CPU's affinity and cluster coordinates. Multiple CPUs require a declared PSCI conduit. The host test checks the projected DRAM, all CPU tuples, the running CPU and clock output through SecureDT, the pinned XNU functions `ml_readprop`, `ml_is_boot_cpu` and `pe_identify_machine`. It does not run the scheduler or initialize the interrupt controller.

Only the host process receives the test tree over stdin. This tree omits production boot inputs such as the random seed. The adapter has no physical authorization path or device image output.
