# Standalone kernel logs through panic entry

The strict standalone reached the same reported Image4 interface failure
as the earlier standalone builds. It reached this point in 5rt9skmo.
The shorter 6bpxziwq capture of the same kernel ends at arm_vm_init entry.
Neither observation establishes a boot or anything about a physical board.

~~~sh
export OPD_SOURCE_CHAIN=../build-ci/chain
python3 -B -m source_checks.standalone_log
python3 -B -m unittest -v source_checks.test_standalone_log source_checks.test_bootlog
~~~

The comparison reads the pinned receipts and their saved EL1 observations
in the WSL workspace. It checks the local clock and printf source model.
The four portable tests also run without OPD_SOURCE_CHAIN. The three
integration cases use nine receipts and 117 message snapshots.

## Controls

| Capture | Command and display | Last log stop | Bytes | Lines | Bytes after removing timestamps |
| --- | --- | --- | ---: | ---: | ---: |
| 6bpxziwq, rx_7vzjf, 9_ggen4k | empty, no display | arm_vm_init | 243 | 3 | 195 |
| 5rt9skmo | -noprogress, no display | panic entry | 7817 | 100 | 6212 |
| 3e87e8l_, 8q9n8oi5 | -noprogress, no display | panic entry | 7816 | 100 | 6212 |
| ncssr3aq, 7c068xha, gsws3hdj | -noprogress vc-text=1 -v, 800×600 | panic entry | 7751 | 99 | 6162 |

3e87e8l_ and ncssr3aq use the same kernel digest. The first has an
additional 50-byte line reporting no video and the switch to serial
mode. Its timestamp adds 16 bytes. The geometry line also changes.
All serial logs end with the EBS attempt marker. No separate serial
transcript of XNU appears in these archives. The first observed nonzero
console function pointer is at kernel_bootstrap in the shorter stop
schedule. The video runs also sampled the earlier PE_create_console.

The one-byte length difference between the two no-display groups comes
from printing five versus four seven-digit fractions. The local
osfmk/arm/rtclock.c lines 140–141 and 475–478 divide the within-second
tick remainder by the integer quotient of frequency and 1,000,000.
The format in libkern/os/log.c line 706 sets a minimum width of six.
With 62.5 MHz the divisor is 62. At 19.2 MHz in gsws3hdj it is 19.
For example, 8.1000047 in this output is later than 8.999999. Treating
these as decimal seconds would reverse the order. The replay checks
monotonic tick intervals and the proximity of 21 separately printed
counter values per completed trace.

All six long traces have the same multiset of 98 remaining lines after
excluding the display messages and grouping numeric fields and the build
date. This grouping deliberately loses order and values. The strict run
has 57852 free and 7684 wired pages. The other five have 57845–57847
free and 7689–7691 wired pages. Each sums to 65536 pages for a boot
memory input of 256 MiB. The wider DRAM description is separate.
The strict run prints the Firehose configuration before the long-log
configuration, and three swap startup messages before the memory range
message. The older runs reverse both orderings. These observations alone
cannot isolate a build flag as the cause.

## What the stops establish

* Each first C target PC and argument agrees with the saved symbols and
  placement. There is no message snapshot there. The first available
  header at kernel_startup_bootstrap has writer zero and Kdebug index one.
  The six longer observations have 243 bytes at arm_vm_init and 333 at
  its return. The entry link register, saved return PC and original call
  instruction agree in each run.
* At atm_init there are 21 readable early events ending with atm_init.
  By machine_init the index is 22, the early buffer is closed and no
  further payload was read. The [fileset observation](BOOTLOG.md) of
  ktrace as event 22 applies only to that separate run.
* All recorded early overflow flags are zero. The static 128 KiB msgbuf
  has reader zero, consistent snapshots and no observed wrap. The two
  older no-display observers kept only the last 4096 bytes per stop,
  first omitting 271 bytes at machine_init. Overlap recovers the full
  3720-byte prefix missing from each final tail. The debug-buffer fields
  stay zero. Firehose configuration is mentioned, but its independent
  ring contents and drop status are absent.
* The writer stays unchanged between the last initialization stop and
  panic entry. The last captured line reports missing prelink information.
  The Image4 diagnostic comes separately from the saved direct call,
  format, stack arguments, filename and line 592 of kern_trustcache.c.
  This is the call into panic. There is no subsequent panic log capture.
