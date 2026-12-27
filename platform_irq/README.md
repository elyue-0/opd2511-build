# OPD2511 GIC preflight

This opt-in ArmCpu change targets the exact M1 post-WFI source, SHA-256 locked in check.py. The patch is applied to a temporary copy. It leaves the linked kernel, the entry experiment and the M1 manifest intact. [ArmCpu.LICENSE](ArmCpu.LICENSE) accompanies the source context.

Run in the WSL checkout with the archived B8/B29 and third optical evidence, the source cache, Clang and LLD 22, and QEMU 8.2.

~~~sh
python3 -B -m platform_irq.check
python3 -B -m platform_irq.tcg
~~~

## Change

The frozen path initializes the distributor and disables SPIs before identifying a local redistributor. An all-zero TYPER read also compares equal to affinity zero. The patch moves identification ahead of the first controller write. It checks translated spans for alignment, overflow and overlap, and rejects malformed explicit stride properties. A missing property retains the upstream VLPIS fallback for virtual guests. Keep the explicit FDT stride on this tablet.

The selector retains [single-register accesses](https://github.com/UniXNU/ArmCpu/commit/823c6b2e41541eb7ef1c155239b50d57a80c3f84), reads GICR_PIDR2 before each TYPER and stops at Last or the final complete frame. Compare the [Linux redistributor walk](https://github.com/torvalds/linux/blob/master/drivers/irqchip/irq-gic-v3.c) and [GIC register definitions](https://github.com/torvalds/linux/blob/master/include/linux/irqchip/arm-gic-v3.h). This port retains the driver's revision 3 requirement on both interfaces. Revision 4 and all-zero or all-one TYPER values fail closed, even if a future board could legitimately return zero. A successful lookup selects the first matching affinity. It does not establish uniqueness of firmware frame identities or prove controller ownership.

Only the boot CPU initializes the distributor. Shared maps are published after the boot redistributor succeeds. A later hardware failure after a successful selection can still leave partially initialized controller state. There is no attempted hardware rollback.

## Evidence boundaries

* The host test extracts the changed property predicates, selection logic and startup guards. ASan and UBSan check synthetic register rows using the eight CPU affinities and geometry derived from the archived tablet FDT. The test stops at the first possible register write. All 40,320 orderings are exercised with all eight targets. The boot affinity uses the archived third experiment's MPIDR. The live frame order remains unknown.
* The diskless 32 MiB TCG test compiles the actual read accessors and selector as arm64e. LLD 22 emits an ARM64_ALL executable header. The only input MMIO span comes from a fresh QEMU FDT. The test compares every distributor and redistributor trace record to a sequence of non-secure 32-bit PIDR2 and 64-bit TYPER reads. Two virtual CPUs use a 0x20000 stride. The tablet FDT specifies 0x40000. Reject unexpected reads, writes, malformed sizes and stale results.
* The CPU [ID_AA64PFR0_EL1.GIC field](https://github.com/torvalds/linux/blob/master/arch/arm64/tools/sysreg) describes the processor interface. The OPD2511 PIDR2 and TYPER values remain unknown. Keep physical handoff on **HOLD**. Neither test confirms a board MMIO grant, interrupt delivery, post-EBS ownership, SMP or deep sleep.

## Cross-compile the entire units

Run `python3 -B -m platform_irq.objects` for a separate B31/B33 diagnostic. It compiles the baseline and proposed ArmCpu and PE translation units with a local arm64e kernel configuration. The BCM2837 macro follows the cached XNU header selection. It supplies no OPD2511 register values. The script checks the compiler, M1 symbol source, arm64e object subtype, header manifests (342 ArmCpu, 216 PE), global names and exact changes to imported symbols. The patched PE adds memcmp, memcpy and panic and drops strncmp. All three additions have names in the pinned M1 kernel. This is a name check only.

The three other full clock publication units remain on **HOLD** under B31. Both source revisions must reproduce the same four-argument `__ptrauth` diagnostic in bsd/sys/ucred.h. Keep the authenticated-null qualifier intact. These files still require AppleClang validation. No object from this check enters the linked M1 kernel.

## Virtual timer delivery

~~~sh
python3 -B -m platform_irq.delivery
python3 -B -m unittest -v platform_irq.test_delivery
~~~

The harness extracts the patched ArmCpu selection, distributor initialization, wake, enable and timer methods, including their exact register accessors and poll loops. It supplies a minimal C++ object and a private EL1h vector table. The two 32 MiB TCG instances run serially and only access their own virtual controllers. The distributor and redistributor ranges must come from the synthetic FDT and be disjoint from both board ranges. The virtual timer interrupt cell flags in QEMU are 4. The archived OPD2511 flags are 0xff08. Both name PPI 11, giving INTID 27.

The truncated case checks that the only controller access is a GICD_PIDR2 read. The full case checks the first three identification reads, the complete sequence of virtual MMIO writes, the mask enabling only SGI 0 and PPI 27, a single exception at VBAR_EL1 + 0x280 and a pending, enabled timer. The witness contains INTID, count, saved SPSR, ELR, CNTV_CTL, counter at IRQ, programmed deadline and final counter. QEMU must record the rising line, IAR1 read, falling line and matching EOIR1. The test steps ERET, verifies the restored PC, mode and masks, then checks the caller stack. Counter samples vary between runs. They do not measure hardware latency.

This experiment exercises controller operations inside QEMU. The vector acknowledges the interrupt itself. It has no IOService registration, XNU interrupt dispatch, rtclock_intr, PSCI call or physical boot path. A pass keeps OPD2511 on **HOLD**.

## CPU idle and clock provenance

~~~sh
python3 -B -m platform_irq.power
python3 -B -m unittest -v platform_irq.test_power
~~~

The reader follows phandles from each CPU in the archived live FDT. It validates the [PSCI provider](https://github.com/torvalds/linux/blob/master/Documentation/devicetree/bindings/arm/psci.yaml) and separates [CPU idle states](https://github.com/torvalds/linux/blob/master/Documentation/devicetree/bindings/cpu/idle-states.yaml) from the states of parent power domains. Times are firmware declarations in microseconds. They have no measured counterpart in this experiment.

| Nodes | FDT idle state | Suspend parameter | Entry | Exit | Minimum residency |
| --- | --- | --- | ---: | ---: | ---: |
| CPU reg 0 through 0x500, step 0x100 | ret | 0x4 | 93 | 129 | 560 |
| CPU reg 0x10000 and 0x10100 | ret | 0x4 | 172 | 130 | 686 |
| cluster-pd0 and cluster-pd1 | ret-pll-off | 0x01000054 | 2150 | 1983 | 9144 |
| cluster-pd2, shared parent | apps-pc | 0x0200c354 | 2800 | 4400 | 10150 |

The [pinned upstream ArmCpu header](https://github.com/UniXNU/ArmCpu/blob/13a27d44b1693cfe9073af6ab6264f8a307eccf7/ArmCpuPsciIdle.h) assigns 0x40000004 to SM8550 core power-down. That value is absent from this device tree. Keep the M1 WFI path. These declarations alone cannot establish firmware call availability, OS-initiated coordination, a working resume vector, a wake source or timer survival.

The two [SCMI](https://github.com/torvalds/linux/blob/master/Documentation/devicetree/bindings/firmware/arm%2Cscmi.yaml) services in the capture each own a child called scmi-shmem@0 under a different SRAM parent. The CPU clock references select the PDP performance protocol's domains 0 and 1. They establish no CPU or bus rate. The two 128-byte PDP buffers are inside the 1 MiB no-map reservation starting at 0x81f00000. All four archived maps put the SRAM in one type 0 descriptor. The mailbox controller spans are absent from those descriptions. Keep the reservation out of normal RAM. The reader issues no firmware call, maps no hardware and provides no permission to transact with the mailbox.

## Linked SGI and masked WFI

~~~sh
python3 -B -m platform_irq.idle
python3 -B -m unittest -v platform_irq.test_idle
~~~

The probe checks the unmodified regular M1 and diagnostic M1 images separately, including segment bounds and symbol extents. Three self-contained functions have identical bytes at different virtual offsets. The probe extracts the full PSCI idle control query, SGI selfprobe and timer switch. Each function retains its original BTI and RET. The only part taken from cpu_idle is its unique DSB SY and WFI pair, followed by a local test return. The runner checks the copied bytes again in the temporary executable. No kernel bytes are stored in this repository.

Inside the 32 MiB virtual guest, the idle query returns -1 with M1 idle hooks absent. The SGI selfprobe uses two guard words around its ten results. The caller temporarily enables SIMD for its output stores, then restores CPACR_EL1. The trace must show a single local SGI 0 generation, pending indication, IAR and EOI. This selfprobe polls under a mask. It does not establish delivery to another CPU.

The timer is enabled before DSB SY and WFI with IRQ masked. At WFI return, CNTV_CTL must be 5 and DAIF must still be 0x3c0. The guest must read INTID 27 from HPPIR1 before unmasking, with no exception yet recorded. The same IRQ vector and ERET checks as in the delivery probe then apply. This is a function test with no PSCI firmware call, XNU idle thread or platform sleep. It makes no assertion about tablet wake behavior or power savings.

## Linked M1 deadline programming and idle wake

~~~sh
python3 -B -m platform_irq.deadline
python3 -B -m unittest -v platform_irq.test_deadline
~~~

The test loads the contiguous 13,664,256-byte prefix through the file-backed part of `__DATA` from each sealed M1 binary. It uses an empty RAM tail for zero-initialized data. The monitor checks the prefix on entry and all 10,256,384 bytes of `__TEXT_EXEC` after the timed calls. Every referenced kernel symbol is resolved from the matching Mach-O. The caller checks instructions accessing the relevant thread and CPU fields against the pinned builds. Its small test structures contain a CPU pointer, synthetic clock and idle offsets, and room for the actual state written by M1. They do not represent an XNU thread capable of scheduling.

Each run uses the archived APFS test ADT for the selected timebase, minimal boot arguments, fresh QEMU GIC addresses and no APFS disk. The original linked `PE_init_platform(false, args)` returns after SecureDT and clock initialization. The listener checks the ten reported clock fields, both scale factors, denominator shift and reciprocal. The source-level optional clock patch is absent here. The archived ADTs contain virtual CPU and bus rates.

The test then follows the M1 calls through `setPop`, `ml_set_decrementer`, `ml_get_decrementer`, `SetIdlePop`, `ClearIdlePop` and `ml_get_timer_pending`. It samples the counter at the MRS in `ml_get_timebase`, observes the effective delay stored by M1, steps each MSR to CNTV_TVAL_EL0 and checks CNTV_CVAL_EL0. The configured delay in counter ticks must be `ceil(delay * den / num)`. A positive decrementer read must convert back to the published timebase. An expired signed value must retain its original bits.

| Timebase | Expired target, minimum 10 ticks | Distant target, maximum 2147483647 ticks |
| --- | ---: | ---: |
| Native 19.2 MHz | 10 | 2147483647 |
| Scaled 24 MHz | 8 | 1717986918 |

A third request targets a point 100 ms ahead. Zero idle latency preserves the programmed deadline. A test latency of 10 ms advances the idle target while preserving the original target. The virtual timer wakes WFI with IRQ masked. The linked clear path must remove the idle marker without rearming a pending timer. On unmask, the test vector receives INTID 27 exactly once and the normal delivery checks apply.

The two periods are synthetic inputs. Only the deadline and dispatch tests opt in to QEMU `-icount shift=3,align=off,sleep=on` on one CPU. This counts instructions while running and allows the guest to sleep in WFI. Host scheduling between the counter sample and a relative TVAL write would otherwise alter the programmed CVAL. The instructions between sample and write still consume virtual time. All exact clipping, rounding, strictly earlier idle CVAL, pending state and IRQ checks remain in force. The harness also checks that each of the first three inferred write times precedes or equals the next counter sample.

The original T5 traceback contained no individual samples. A separate reproduction on QEMU 8.2.2 with the original clock held the host vCPU thread for 20 ms just before the fourth M1 TVAL write via a test-only QEMU instruction callback. The M1 bytes and guest registers were unchanged. The resulting [rejected recording](tval_host_delay.json) shows a 7,653-tick gap from sampling to the regular write and a 397,110-tick gap for the idle write. The extra 389,457 ticks exceeded the intended 192,000-tick advance, leaving the idle CVAL 197,457 ticks late. The regression test still rejects this sample. This reproduces one cause of the assertion without attributing the original failure to a particular host event.

No physical latency is measured. The test uses a private stack, a test vector and a single virtual CPU. No XNU scheduler, kernel boot, firmware sleep, physical MMIO or device change occurs. Physical handoff remains **HOLD**.

## Linked ArmCpu and XNU timer dispatch

~~~sh
python3 -B -m platform_irq.dispatch
python3 -B -m unittest -v platform_irq.test_dispatch
~~~

This adds a second vector mode to the linked deadline test. The vector samples HPPIR1, saves registers, accounts for entry and calls the unmodified linked `ArmCpu::interrupt()` directly. Only the linked M1 code reads IAR1, rearms the timer and issues EOI. The first 48 bytes of interrupt bookkeeping in the caller must match the full `BEGIN_INTERRUPT_HANDLER` prefix at `_fleh_irq` in both images. The vector records the actual ELR and SPSR in the three saved-state fields used here. It requires a balanced preemption count and restores all general registers on return.

The linked `timer_call_queue_init` initializes an empty queue. The scheduler's running timers are inactive. The test calls `timer_set_deadline` with the current target, uses the same early idle wake as the deadline test and waits under the IRQ mask until the original target has passed. This intentionally creates a due, empty timer queue. No task or callback is installed. The observer checks the following events in both M1 images at 19.2 and 24 MHz.

* M1 reads IAR1 equal to 27. Its `rtclock_intr` and `timer_intr` receive kernel mode and the interrupted PC.
* The queue's deadline has expired. The linked `timer_queue_expire` acquires and releases the same ticket lock. The sampled preemption levels are 0 before dispatch, 1 on entry, 2 while locked, 1 after release and 0 before ERET.
* `running_timers_expire` and `running_timers_deadline` use the processor slot calculated from the linked per-CPU symbols. The empty queue returns EndOfAllTime. `timer_resync_deadlines` reaches `setPop` and arms the maximum delay through `ml_set_decrementer`.
* The virtual timer line drops before M1 writes EOIR1 with INTID 27. A final IAR1 read returns 1023. ARM CPU, per-core and XNU counters each show one timer interrupt. CNTV_CTL remains enabled and no interrupt is pending. The observer checks all 47 GIC events, stack and register preservation, the new timer deadline and the final executable bytes.

A trial without the preemption increment had entered preemption statistics after ticket unlock and taken an FP/SIMD exception. Matching the pinned entry bookkeeping addresses that fixture error. The test does not change any XNU instruction or authentication setting. Its private vector uses the interrupted stack and a partial context. It cannot establish full `fleh_irq` or `sleh_irq` behavior, handler registration, a timed callback, a scheduler wakeup, task execution or physical interrupt ownership. Physical handoff remains **HOLD**.

## First PE call before clock discovery

Run `python3 -B -m platform_irq.pe_alignment` to check the ordinary and entry-logging M1 binaries and the two archived APFS ADTs. The script inspects the linked `common_start` register setup in both sealed M1 images. It independently checks the archived PE, SecureDT and identify-machine snapshots. All six snapshots have SCTLR_EL1 equal to 0xfc54793d with its alignment-check bit clear. The observed PE argument is a 16-byte-aligned virtual pointer. In the pinned `osfmk/arm/arm_init.c` the PE receives the copy at `const_boot_args`. Moving the original loader buffer alone would leave this copy's alignment unchanged.

Each 32 MiB MMU-off guest invokes the linked `PE_init_platform(false, args)` with its own argument copy. The ADT address is constant across the four controls. The caller supplies only its test stack and the register state needed for the experiment.

| Test input | Observed result before or at PE return |
| --- | --- |
| SIMD available, alignment checks at guest reset default | SecureDT and clock identification reached, PE returns |
| SIMD available, strict alignment | +0x88 LDUR Q0 reads args + 0x38, ESR 0x96000021 |
| Strict alignment and an artificial 8-byte displacement of the copy | +0x8c STR Q0 writes PE_state + 0x10, ESR 0x96000061 |
| SIMD unavailable at guest reset | +0x88 LDUR Q0 traps with ESR 0x1fe00000 |

All three expected faults precede SecureDTInit. They separate these two vector accesses from any later ADT property alignment issue. They do not reproduce the archived guest's operating state or identify a PID 1 fault. A passing property-reader test alone cannot establish a strict-alignment PE boot. The experiment changes no boot defaults. Physical handoff remains **HOLD**.
