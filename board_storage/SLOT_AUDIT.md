# Slot metadata in archived observations

The three Android returns match the 29 selected partition hashes and retain
slot suffix `_a`. The second baseline reused the first return. None of the
three runs has a pair of GPT observations. The only reviewed snapshot was
created on 2026-12-24 at 22:36:02 +08, before all three runs. It cannot tell
us which slot attributes were present during any trial.

Run against saved files only. There is no device or transport code in this
module. No sector contents, device identifiers or GUIDs enter the report.

```sh
python3 -B -m board_storage.slot_audit \
  --records /mnt/e/OPD2511-rescue --evidence /mnt/e/OPD2511/evidence
python3 -B -m unittest -v board_storage.test_slot_audit
```

The default report has `pair: null`. Exit zero means the historical files
and receipts agree. The fixture tests are skipped outside the lab.

For two independently saved observations, add `--before-audit FILE` and
`--after-audit FILE` pointing to each folder's v2 receipt, plus
`--between TIME` with a zoned ISO 8601 event timestamp. Both acquisitions
must postdate the third return. Verification of the first must precede the
event and creation of the second must follow it. Invalid input or unequal
endpoints return status 2. The timestamps and receipts are supplied
evidence. They cannot independently establish event attribution. Equal
endpoints cannot exclude writes followed by restoration.

Each verified v2 receipt must cover the same board, six disks, fixed layout,
156 entries, alias mapping and 30 saved metadata files. The original manifest
can be complete or have exactly the reviewed `last_parti` alias discrepancies
resolved by the v2 evidence. The original snapshot itself cannot serve as a
new endpoint. The reader checks the protective MBR marker and type, both GPT
headers and arrays, their CRCs, the individual SHA-256 receipts and decoded
entries. The comparison covers all 64 attribute bits and all saved bytes,
including unused entries and padding. Partition layout drift fails validation.

## Why the Android payload comparison is insufficient

In a [public multi-slot CmdBoot implementation](https://github.com/SHIFTPHONES/android_bootable_bootloader_edk2/blob/7d391d8b1059ed48259728cab004ca6f16ee3de2/QcomModulePkg/Library/FastbootLib/FastbootCmds.c),
the path calls `ClearUnbootable`. Its [partition table code](https://github.com/SHIFTPHONES/android_bootable_bootloader_edk2/blob/7d391d8b1059ed48259728cab004ca6f16ee3de2/QcomModulePkg/Library/BootLib/PartitionTableUpdate.c)
can update GPT metadata when attributes differ. Such metadata lies outside
the payload hashes. Applying just that revision's [field definitions](https://github.com/SHIFTPHONES/android_bootable_bootloader_edk2/blob/7d391d8b1059ed48259728cab004ca6f16ee3de2/QcomModulePkg/Include/Library/PartitionTableUpdate.h)
to the archived values yields this interpretation.

| Entry | Saved attributes | Priority | Active | Retries | Successful | Unbootable |
| --- | --- | ---: | --- | ---: | --- | --- |
| boot_a | `0x0077000000000000` | 3 | yes | 6 | yes | no |
| boot_b | `0x007b000000000000` | 3 | no | 7 | yes | no |

The OPPO bootloader implementation and attribute ABI remain unverified.
No result from this reader grants authorization to boot or change storage.
