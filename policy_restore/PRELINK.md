# Cold-profile prelink intake

**Both historical filesets are held.** The read-only [adapter](prelink.py) independently checks the plaintext inputs and the two selected closures. It never invokes a packer, importer, firmware, QEMU or device. It neither accepts a signing key nor authenticates an Apple component. It does not authorize user space, PID 1 or physical handoff.

## Offline replay

Use the existing WSL source and stock caches adjacent to the checkout. Python 3.11 or newer is required.

~~~sh
python3 -B -O -m unittest -v policy_restore.test_prelink
python3 -B -m policy_restore.prelink --historical
~~~

The historical command exits 2 with a HOLD report. Exit 1 indicates invalid evidence. The optional input-only check can return 0 with STATIC_MATCH_ONLY when all static conditions hold. Every result leaves runtime trust and boot unqualified. The [later delayed-stack review](DELAYED_RECOVERY.md) covers the separately imported plaintext, both measured layouts and an ArmVirt recovery run. Add --cold-stacks for that profile.

## Intake contract

Have the separate A12 intake preserve its stdout JSON and publish the verified byte-identical result.json using its report-out option. Use the expected revision and receipt digest from that independently checked run. Supply only the three corresponding plaintext products already imported through the authorized process.

~~~sh
python3 -B -m policy_restore.prelink \
  --intake "$INTAKE" --report "$RESULT" --revision "$REVISION" \
  --report-sha256 "$REPORT_SHA256" \
  --collection "$COLLECTION" --standalone "$STANDALONE" --noctf "$NOCTF"
~~~

The adapter checks the intake transcript, cross-package product identities, cold-build receipt, all three native Mach-O files and their relationships. The standalone file cannot serve as the prelink input. The 26C5035r stock KC, OS profile, toolkit sources and fixture hashes are fixed locally. No tool from the stock kit is executed. A new kernel needs a new symbol map. Inputs are never recovered from paths recorded inside JSON.

To audit separately prepared outputs, append the following arguments to the same command. Both stages and three independent SHA-256 pins are required. Keep proposed products separate from the old caches.

~~~sh
  --pair "$PAIR_DIR" --pair-sha256 "$PAIR_SHA256" \
  --apfs "$APFS_ZLIB_DIR" --apfs-sha256 "$APFS_ZLIB_SHA256" \
  --map-sha256 "$COMMON_MAP_SHA256"
~~~

Each directory must contain kernel.macho, kernel.json, kernel.map.json, summary.json and the exact mach.development.bcm2837.unstripped.noctf. The summary fields follow the existing two-root or APFS + zlib schemas. Both stages use the same reviewed KC and unstripped native source. Hashes supplied by the package itself cannot substitute for independent pins. The adapter trusts the operator's source of pins and A12 evidence. It cannot prove their provenance from a self-contained directory.

The adapter checks the real closure, per-consumer dependencies, named mappings, selected executable bytes, member metadata, outer protections, entry branch, bootstrap TCR, chained pointers, split records and the [embedded policy observations](final_image.py). The fileset uses a 16 KiB chained-fixup page descriptor and 4 KiB initial kernel translation granules. The checks distinguish both dimensions. A static import match cannot prove ABI, policy execution, stock code signing or a successful load.

## Historical measurements

Both stages share revision 8ae7f35cf5b0754d7cc13f57c0aa614e3c6f4971 and the same pre-CTF native digest. They each contain seven KPI resource records.

| Evidence | Security pair | APFS, IOStorage and zlib added |
| --- | ---: | ---: |
| Closure IDs / executable KEXTs | 14 / 7 | 18 / 11 |
| Satisfied version edges | 53 | 81 |
| Distinct strong imports | 831 | 1,704 |
| Absent from native externals and direct providers | 0 | 0 |
| Unlisted by the consumer's declared native KPI sets | 147 | 176 |
| Accounted chain slots | 130,540 | 143,587 |
| KEXT slots / retargeted slots | 13,364 / 5,024 | 26,411 / 13,947 |
| Native split records | 444,304 | 444,304 |
| Intact excluded stock code spans | 354 | 350 |
| Nonzero bytes in unowned mapped executable spans | 43,141,929 | 41,628,178 |

The five-root KPI gap splits into 120 IOKit, 40 libkern and 16 private names under the stock declarations. The full-stock map has 3,717 named targets and 139 misses, all attributed to unselected consumers. Both closures share one AMFI stack-shift import discrepancy. The checker verifies that exact discrepancy and keeps it on hold. The same two nonempty IOKit personalities are absent in each output. Eight further excluded stock code spans overlap the replacement XNU code. Unregistered bytes do not establish executable dispatch.

Both embedded kernels retain the 41 checked dependencies and the signing startup registration. Both have initial policy values [1, 0, 0] and fail six policy checks. Neither qualifies for the stricter profile. The stock family, ABI discrepancies, mapped residual code and personality omissions require independent review even after a new enforced kernel is available.

## Existing chain boundaries

Reviewed against the frozen tree and integrated branch through 5ed60ad.

| Component | Constraint for a fresh input |
| --- | --- |
| [offline/prelink.py](../offline/prelink.py) | Its recovery routine couples encrypted input handling to a historical archive layout. Its mapping success alone cannot certify enforcement. This adapter consumes independently imported files. |
| [offline/root_contract/prelink.py](../offline/root_contract/prelink.py) | Local paths, revisions, native SHA-256 and expected two-, four- and five-root output digests select prior builds. |
| [offline/check_candidate.py](../offline/check_candidate.py) | Its top-level audit assumes the security pair. The adapter binds the reviewed lower-level checks to the exact selected closure without modifying its root list. |
| [adt/fileset.py](../adt/fileset.py) | The storage member set depends on STORAGE_INPUTS tuples. The zlib root is recognized by one COMPRESSION digest. |
| [platform_lab/vfs.py](../platform_lab/vfs.py), [root_follow.py](../platform_lab/root_follow.py), [ram.py](../platform_lab/ram.py) | REVIEWED, MOUNTABLE and COMPRESSION gate tracing, root storage and decompression observations. |
| [chain/run.py](../chain/run.py) | Requires the exact kernel digest, fileset audit and scoped trace inputs. The integrated trust observation also binds the compressed restore digest. |

This table describes the original historical controls. The strict profiles now have independent digest checks for their own ArmVirt measurements. No previous launch result transfers to another build.
