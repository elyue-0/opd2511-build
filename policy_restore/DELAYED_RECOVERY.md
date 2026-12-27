# Delayed-stack XNU and the recovery volume

The [second strict link](https://github.com/elyue-0/opd2511-build/actions/runs/52161155235) ran as an ArmVirt fileset with the same unmodified recovery volume as the [first strict run](MEASURED.md). **M3 remains on hold.** The kernel mounted md0s1 and devfs. PID 1 received SIGKILL during the launchd signature failure in EL1. No user instruction was observed. No device or physical handoff was involved.

## Separate inputs

The two-root and five-root layouts were freshly measured from the separately reviewed pre-CTF file. The [three inputs](receipts/52161155235/final_image.json) belong to commit 86ad2de0e0c33f1ba6623807ff0bdcbf68f4bf3a. The [input review](receipts/52161155235/input.json) compares the same selected closures as the first run. The [output review](receipts/52161155235/review.json) checks both filesets, the common map, the segment-relative locations of all cold targets and the instructions at each new location. The two relocated 1,052-byte sequences have the same normalized digest as the [standalone](../bootstrap_trace/STRICT_PAIR.md). Their linked bytes differ from the standalone.

| Observation | First strict | Delayed strict |
| --- | --- | --- |
| Run | 52137415235 | 52161155235 |
| Five-root specimen prefix | 413d4610e932 | 0ab113383b32 |
| Five-root chain slots | 143,515 | 143,515 |
| Retargeted KEXT slots | 13,947 | 13,947 |
| Native split records | 444,004 | 444,006 |
| Startup callback PC | 0xfffffff00c20e278 | 0xfffffff00c20e298 |
| Reason creation PC | 0xfffffff00bea0368 | 0xfffffff00bea0388 |
| Recovery capture | test-nmw420yp | test-l987301d |

The [symbol comparison](observations/52161155235-relocated.json) found 3,083 named functions at +32 bytes, 347 unmoved functions and 287 unmoved data targets across the full map. The 139 unresolved targets belong to consumers outside the selected sets. Of 41 observer symbols, 23 moved and 18 did not. Both specimens have zero missing strong imports in the selected closures. The five-root review still records 176 imports outside consumer KPI declarations, two omitted personalities, a stack import discrepancy and residual executable stock content. These are four open static issues. The comparisons and virtual observations cannot qualify ABI compatibility or a physical image.

## Runtime observations

The independent [recovery index](observations/52161155235-recovery.json) covers 730 files listed in the result. Its only differences from the [earlier index](observations/52137415235-recovery.json) are the run, kernel and result identities. The [translation review](observations/52161155235-aperture.json) checked 131 stops, 3,591 read chunks and 21 TTBR1 table pages. Its 23 task stops remained in EL1t. It did not inspect user pages. The guest used a volatile memory disk, a temporary read-only ESP and a pinned 385,875,968-byte recovery input. The option ROM warning for vgabios-ramfb.bin persisted. The recorded virtual GOP and console checks passed.

* The three enforcement values stayed at 1 at 28 sampled stops. The TrustCache property lookup returned −1. No cache was supplied. The runtime counters were zero at the documented stops.
* The first init lookup returned 2. The fallback reached /sbin/launchd. Queries of types 1, 2 and 3 each returned 56. The MAC result was 1. The signature loader, parser and program loader each returned 4. The observed reason was namespace 9 and code 1. This reason alone does not diagnose malformed bytes.
* The probes for _load_dylinker and _process_signature were still pending. The observer did not record a final exec errno or an EL0 transition. A supported trust path for the exact restore environment remains an external dependency.
* The first offline replay still expected the original reason caller. The checker now binds all five direct calls separately per image and verifies their instructions. An intermediate index also reused a local digest variable. Its replacement is checked against the pinned result digest. Both corrections used the original evidence. There was one new recovery boot.

## Offline verification

Use the integrated WSL checkout with the authorized local kernel directories, unchanged volume, capture directories and matching ArmVirt-only EFI paths. Set M and D to the first and delayed mapping directories. The first two commands return 2 on the recorded HOLD and 1 for invalid evidence. The aperture command includes the full firmware replay. It returns zero for valid evidence of the observed failure.

~~~sh
python3 -B -m policy_restore.relocated --original "$M" --delayed "$D"
python3 -B -m policy_restore.recovery --cold-stacks
python3 -I -B offline/vm_aperture.py chain/test-l987301d --kernel "$D/apfs/kernel.macho" \
  --sha256 0ab113383b32baa458a4d354d8d8b78f0da33b8449c51ab63daec4f1938447fc
OPD_ENFORCED_MAPPING="$M" OPD_DELAYED_MAPPING="$D" OPD_MEASURED_CHAIN=chain OPD_DELAYED_CHAIN=chain \
  python3 -B -O -Werror -m unittest -v policy_restore.test_measured policy_restore.test_recovery \
  policy_restore.test_relocated policy_restore.test_prelink pid1_trace.test_reason trust_inputs.test_startup
~~~

The read-only prelink auditor accepts the [documented inputs](PRELINK.md) with --cold-stacks for this profile. Keep historical and strict outputs in separate directories. No trust data, raw guest captures, private native products or firmware are distributed through these receipts.
