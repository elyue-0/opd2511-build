# Enforced run 52137415235 and the 26C5035r consumers

**No new missing provider or changed export class was found among the 176 names.** Three process-policy interfaces have configuration-dependent behavior under strict enforcement. The 4 KiB translation capability query also has a concrete limitation that was already in the pinned Apple implementation. Changing a declaration cannot change those semantics. Keep the existing kernel versions, mandatory checks and launch HOLD.

## Evidence boundary

The [reader](private_abi.py) binds the pre-CTF file with SHA-256 74c1945cf5881438be55d9679e17c8a1116a98a3ec69b048e9ac273c25ec80af to the approved job receipt and existing static observations. The revision is b81cb0c16e74f3441a92e8bfbb53e4df6bae33a7. All 6,124 locally reproduced sources plus the five separately restored public headers match the source inventory recorded by the Apple job. The eight generated configuration groups and 1,086 object paths also match. The source and preprocessor observations use the pinned local reproduction. They do not establish what a closed-source consumer does at runtime.

The [historical KPI audit](KPI.md) already covers the declaration inventory. This comparison reads symbol and deployment records, compares source text and reuses the existing result for the selected name sets. It does not inspect native instructions, launch a guest, alter a binary or grant any entitlement.

## What changed

* The historical kernel had 25,389 external definitions. The enforced kernel has 25,378. None of the 11 retired names has a declared strong or weak import in any of the 369 executable stock KEXTs. Indirect use outside recorded imports remains untested.
* The nine embedded symbol sets are unchanged. For every one of the 176 names, all three kernels have a distinct external section definition in the executable text section with the same nlist type and descriptor. Address equality is unnecessary for a fresh link. The 160 reserved names remain a declaration and independent layout review matter.
* Nine selected modules declare a dependency on the private KPI group. Only three consume the specific 16 platform-private names under review. These account for 17 consumer/name pairs. The overlap is the CSR query. The [Apple OSKext private dependency restriction](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/libkern/c%2B%2B/OSKext.cpp#L9816-L9855) is retained in the source. Metadata alone cannot prove approval of any private KPI consumer.

| Stock consumer | Version | Private requirement | Imports in scope | Declared role |
| --- | --- | --- | ---: | --- |
| AppleMobileFileIntegrity | 1.0.5 | 8.0.0 | 11 | Root |
| APFS | 3288.60.7 | 15.0 | 5 | Local-Root |
| IOStorageFamily | 2.1 | 8.0 | 1 | Local-Root |

## Semantic limits

All 16 C declarations and the corresponding source implementations match pinned Apple XNU ac9718fb1af618d5ce8678d0dc6e8a58f252216f across the reviewed trees. This is a source comparison against XNU 12377.121.6. No source equivalence to the proprietary 27.3 kernel is claimed.

| API family | Count | Observed constraint |
| --- | ---: | --- |
| Mandatory process controls | 3 | The enforced build selects the restrictive branches in the original source. The reviewed preprocessor output retains no operation that relaxes policy. The implementation text itself is unchanged. |
| Supplemental signature metadata | 4 | The generated profile retains the feature and the preprocessed accessors include their data paths. Valid inputs and authorization remain necessary. |
| Process flag queries | 2 | Original process flag accessors remain. A per-process observation cannot certify the global policy or launch eligibility. |
| Translation capability | 1 | [Apple's original query](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/bsd/kern/kern_cs.c#L374-L378) reports no support. The historical and enforced source keep this result. Native 4 KiB translation granules and this capability are separate observations. The import alone does not establish that launchd requires this feature. |
| CSR | 1 | The generated configuration selects the device-tree policy source. Presence of an export cannot supply authenticated policy inputs. |
| Storage attributes and provider interfaces | 5 | One storage attribute and four storage provider interfaces retain their declarations and source implementations. No device or storage operation was performed. |

## Deployment declarations

The stock kernel targets macOS 27.3. Both local kernels retain an iOS 27.0 Mach-O deployment record alongside the macOS XNU target define. Each of the three consumers declares MacOSX and LSMinimumSystemVersion 27.3, with SDK build 26C5035p, within the pinned 26C5035r stock collection. Each member lacks an individual build-version command. Its bundle declarations remain distinct from kernel deployment, KPI compatibility floors and recovery OS identity.

The optional recovery check reads only the existing A07 image inventory and deployment metadata from the pinned APFS volume. Its system version is macOS 27.3 build 26C5035r. All 430 slices use the macOS 27.3 SDK and the two slices of each file agree. The minimum macOS version is 27.3 for 408 slices, 11.0 for 18, 15.0 for two and 26.0 for two. A second Mac Catalyst declaration occurs on 340 slices. The PID 1 closure contains 118 slices targeting macOS 27.3 and two targeting 15.0. Both slices of launchd and both slices of dyld declare only macOS 27.3.

The [XNU loader](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/bsd/kern/mach_loader.c#L1894-L1917) reads the incoming image's platform, SDK and minimum version. A local kernel deployment tag cannot by itself prove that the guest rejects a particular user executable. These observations concern the recovery volume. They do not qualify general desktop applications, signatures, trust inputs or PID 1.

## Reproduction

Run in the integrated checkout with the existing WSL evidence. The named scratch stage and receipt digests are pinned in the reader. Missing evidence requires separate review. Exit 2 records a completed comparison under HOLD and exit 1 rejects invalid evidence.

~~~sh
python3 -B -O -m unittest -v policy_restore.test_private_abi
python3 -B -m policy_restore.private_abi --restore
~~~

Omit the restore option to limit the comparison to sources, the existing receipts, kernel exports and stock consumer metadata. Leave the reviewed binaries and version fields unchanged. Keep the strict [prelink admission checks](PRELINK.md) independent of these compatibility observations.
