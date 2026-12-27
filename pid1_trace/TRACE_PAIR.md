# Two sealed PID 1 denials

In the initialized WSL `build-ci` checkout, use the original saved EFI witnesses, APFS
volume, ADT host tool, recovery collection and both capture directories. Both commands
are offline. They neither start a guest nor read user pages.

```sh
python3 -B -m pid1_trace.trace_pair | sha256sum
OPD_PID1_PAIR=1 python3 -B -Werror -m unittest -v pid1_trace.test_trace_pair
```

The JSON SHA-256 is `1f908429ed22212e3c727b34419f1acede671da9d728d4ef54337e7ee8e100b0`.
The test module runs three controls without the variable. Setting it adds three original-input
tests. The tool accepts only the two frozen reports in [trace_pair.py](trace_pair.py).
It requires every listed record and its digest, rejects extra files and links, and repeats the
inventory after each independent [saved chain and page table replay](../offline/vm_aperture.py).
Run the full chain verifier directly if a particular chain fails. No alternate pin or
partial-capture mode is provided.

| Capture | Files including result | Snapshots | Read chunks | TTBR1 table pages |
|---|---:|---:|---:|---:|
| `test-6_b7wuta` | 669 | 119 | 3,291 | 21 |
| `test-ljj0hj6t` | 716 | 128 | 3,470 | 20 |

The kernel, firmware, boot arguments, original ramdisk, memory geometry, QEMU options
and native 19.2 MHz timebase match. Raw capture directories and generated hashes differ.
The loader comparison bounds the 26 changed bytes to a public per-run marker and the
CodeView build record. The Apple device tree differs in 253 seed bytes. The QEMU FDT
differs in its two seeds and a single alignment byte. No seed values enter the report.

The newer trace adds nine [startup stops](../platform_lab/startup_trace.py). The
device-nub creation and CPU start return records move relative to other early stops.
The comparison requires all remaining stages to retain their order. The two firmware
counter deltas differ, as does the recorded early fault address. Neither counter delta
measures PID 1 latency.

## What repeats

[Image identity](identity.py) is bound to both MAC calls, the same image_params at
panic within each run, the original fileset and freshly read recovery binaries.
[The first-user gate](first_user.py) independently rejects each observed MAC denial.
The checker compares all 18 stops from the fallback lookup through panic in order.
It retains stack depth relative to the lookup, PC, kernel translation state, flags,
CPU and timer configuration, caller, selector, digest, return status and panic details.
It compares only selected register fields. Opaque return context is outside this claim.

All 13 tracked address fields differ, including the task TTBR0 register, stack,
image_params, process, reason, two vnodes and six query digest locations. The report
lists only their names. No user translation is followed. The 18 IRQ count pairs
match across traces, with timer counts running from 14 to 30. The stable observations
have SHA-256 `d65f6673dbf3d8c38ca68b8a822bd9b67c5b27bfaa6390ecaa94a43be1bb997e`.

Each trace shows selectors 1, 2 and 3 on launchd and dyld. Every query returns 56,
each MAC check returns 1, and the terminal panic reports namespace 9 and code 8.
This reproduces the EL1 policy denial. Both traces retain the physical handoff hold.
Neither establishes EL0 execution, guest trust acceptance, or native board execution.
