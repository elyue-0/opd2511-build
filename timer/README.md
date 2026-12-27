# Isolated QEMU virt virtual-timer check

Run from the repository root on WSL with Python 3, clang-22, ld.lld-22,
llvm-nm-22, fdtget and qemu-system-aarch64. Trace parsing and the machine
profile were tested on QEMU 8.2.2. An incompatible trace fails validation.

    python3 -B timer/run.py
    python3 -B timer/run.py --replay ../m1-work/virt-timer/run-XXXXXXXX
    python3 -B timer/test_saved.py ../m1-work/virt-timer/run-XXXXXXXX

Use the directory printed by the first command. Replay rechecks the raw
records, ELF symbols, virtual DTB, hashes and current fixture sources. The
third command mutates inputs in memory and requires each negative to fail.
Hashes detect accidental changes and are unsigned.

The runner checks a DTB dumped by the same QEMU configuration, then runs
a freestanding ELF twice with one EL1 CPU, no guest disk, NIC, boot firmware
or OS. It accepts no external ELF, DTB or address inputs. All addresses and
CPU identity checks belong to this virtual profile. Results cannot establish
XNU's timer setup, interrupt handlers or physical hardware behavior.

Each phase arms CNTV_CVAL for 19,200 ticks. The first three hold one gate
closed for another 3,840 ticks and require an unchanged IRQ count. The
fourth lets the timer fire normally. Every phase must take exactly one
INTID 27, disable CNTV, EOI, clear active state and return to the recorded
ELR. QEMU timer writes, redistributor level transitions, vector entries and
ERETs must agree with the 896-byte guest record and QMP register snapshot.

| Gate at sample | CNTV_CTL | Enabled | Pending | HPPIR1 |
| --- | ---: | ---: | ---: | ---: |
| DAIF.I | 5 | 1 | 1 | 27 |
| GICR PPI 27 disabled | 5 | 0 | 1 | 1023 |
| CNTV.IMASK | 7 | 1 | 0 | 1023 |
| Open, before deadline | 1 | 1 | 0 | 1023 |

Delivery and clock accuracy are separate. CNTFRQ_EL0 must report 19,200,000
Hz. Each masked calibration loop also measures CNTVCT over 500,000 pairs
of SUBS and B.NE. With TCG icount shift=0 this is about 1 ms of virtual
time. The verifier fits both these measurements and QMP's guest instruction
count to one of two disjoint models. Four loops and 88,320 timed ticks
predict 8,600,000 instructions at nominal frequency, or 8,592,640 at
52 ns/tick, plus a small harness overhead. The latter model matches the
tested QEMU build (about 19,231 ticks per loop). Successful IRQ delivery
can therefore coexist with nominal_rate_consistent=false. These tolerances
apply only to this fixture and virtual clock, never wall-clock latency.
