# Strict delayed-stack XNU in ArmVirt

The [second strict Apple build](https://github.com/elyue-0/opd2511-build/actions/runs/52161155235) compiled revision 86ad2de0e0c33f1ba6623807ff0bdcbf68f4bf3a on the Intel runner with Xcode 26.6. It compiled 1,086 kernel objects from an empty object tree. The [three local product audits](../policy_restore/receipts/52161155235/final_image.json) have zero undefined symbols and initializers 1, 1, 1. The complete standalone reached arm_vm_init through UEFI. In a separate headless run it returned from that function and reached the same missing Image4 interface as the older strict standalone.

These are **virtual observations only**. The physical [fourth experiment](../trial4/README.md) used a separate diagnostic which stops before translation. The [strict recovery fileset](../policy_restore/MEASURED.md) supplies AppleImage4 through a different path. Neither new standalone run included a fileset, APFS or launchd.

The [subsequent fileset run](../policy_restore/DELAYED_RECOVERY.md) measured the same source profile with AppleImage4, AMFI and APFS.

## Reproduced observations

* The normalized 1,052-byte startup sequence in all three links matches the [source experiment](COLD_STACKS.md). Each has a new linked-range digest of 26c5f59b762e7966ec817d5623bdb52a1a6ce18393b1c16e905ce07e4a3f96d8. A fresh WSL object resolved at the Apple standalone symbols matches byte for byte. The actual standalone digest is 25823ff329c2b112811f044e6c437ed876562373fc3d4cfaeb82449391726c78.
* Direct TCG loaded the unmodified standalone at [0x886004000](../policy_restore/receipts/52161155235/high.json) and [0x8ffe04000](../policy_restore/receipts/52161155235/carry.json). Both runs recorded 18 stops with separate 512 MiB host caps and no max or OOM events. Both halted before executing arm_init. The second placement crosses a 4 GiB boundary between the table pool and code.
* test-zhmhm76u used the low ArmVirt placement, a read-only temporary ESP, a 1,744-byte ADT and the firmware path. The observer checked 18 switch stops including three single-stepped cold branches. The two stack banks and low vectors remained at physical addresses through MMU synchronization. The high vector came after both stack conversions. The seven observed C entries ended at arm_vm_init. Twelve virtual and physical reads checked the three policy words at two C stops.
* test-bc40wfjq is a separate continuation. It has the ordinary TCR and C observations. The fine-grained banked observations belong only to the previous run. The return PC was 0xfffffff007c2ab20. TTBR0 and TTBR1 changed from 0x481b7000 and 0x481b8000 to 0x49a24000 and 0x49a25000. The last of 14 continuation stops was panic from kern_trustcache.c line 592. The run correctly returned 2 with HOLD. Both firmware runs printed an unavailable vgabios-ramfb.bin option ROM warning. No framebuffer behavior is inferred.

| Low ArmVirt stop | Original strict | Delayed strict |
| --- | --- | --- |
| SP before TCR write | 0xfffffff007ee4000 | 0x48ee4000 |
| SP at arm_init | 0xfffffff007ee4000 | 0xfffffff007ee4000 |
| arm_init PC | 0xfffffff007c2a08c | 0xfffffff007c2a0ac |
| arm_vm_init return PC | 0xfffffff007c2ab00 | 0xfffffff007c2ab20 |
| VM return TCR | 0x80022a5192511 | 0x80022a5192511 |

The [four-capture comparison](../policy_restore/receipts/52161155235/paired.json) authenticates the original complete ADTs before comparing their shape outside the per-boot random-seed property value. Their initial page table dumps are identical. Arguments agree within each corresponding pair. The early and continuation configurations use different boot arguments. No physical fault handling, warm path, full trust policy or user transition was tested.

## Read-only replay

Use the integrated WSL repository with the saved Actions packages and captures. The first command verifies both encrypted ZIP receipts and the status ZIP with no private keys. The second needs the two locally recovered standalone files and the four complete observation directories. It checks pinned evidence and compares register observations. The full saved-chain commands independently reconstruct each new boot against its matching virtual EFI.

~~~sh
python3 -B -m build_replay.intake.delayed
python3 -B -m bootstrap_trace.strict_pair
K=../m1-work/enforced/52161155235/mach.opd2511.standalone
S=25823ff329c2b112811f044e6c437ed876562373fc3d4cfaeb82449391726c78
python3 -B chain/verify_saved.py chain/test-zhmhm76u --kernel "$K" --sha256 "$S" --require-cold-stacks
python3 -B chain/verify_saved.py chain/test-bc40wfjq --kernel "$K" --sha256 "$S"
OPD_STACK_CHAIN=chain/test-zhmhm76u OPD_STACK_KERNEL="$K" OPD_DEFAULTS_HISTORY=1 \
  python3 -B -Werror -m unittest -v bootstrap_trace.test_strict_pair chain.test_stack_switch \
  chain.test_boot_defaults build_replay.intake.test_delayed
~~~

The [saved public provenance](../policy_restore/receipts/52161155235/provenance.json) covers selected metadata and 16 log lines. The encrypted members and JSON files were in consecutive two-second DOS time buckets. The original job retains its own single-bucket check. The record is a consistency check without remote attestation. See [cold-stack replay](COLD_STACKS.md) for the direct TCG commands.
