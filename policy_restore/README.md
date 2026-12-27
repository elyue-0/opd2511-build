# Optional strict user-space kernel profile

**HOLD for linking, boot and user-space qualification.** This offline derivation repairs a specific set of inherited policy changes in the [frozen review](../trust_inputs/POLICY.md). It produces an isolated source tree and a reproducible compiler report. The historical M1, the entry candidate, CI and all boot media are unchanged.

Run from a WSL checkout with the existing sibling source and tool caches. Use a separate scratch directory with about 130 MiB available.

~~~sh
mkdir -p ../round4/a06/policy_restore
python3 -B -m unittest -v policy_restore.test_restore
python3 -B -m policy_restore.check --work ../round4/a06/policy_restore
~~~

The last command prints a fresh private directory. A completed observation writes review.json and exits 2 with HOLD. A missing report or an unexpected diagnostic invalidates that observation. The tests require the known compiler rejection. An upgraded compiler requires a fresh review.

## What changes

The pinned [Apple XNU revision](https://github.com/apple-oss-distributions/xnu/tree/ac9718fb1af618d5ce8678d0dc6e8a58f252216f), B35 lock, M1 differential and 6,124 source digests must match. Only the listed reviewed spans are restored in memory. Each uses a unique exact postimage or a unique exact changed span when surrounding context drifted. Both the 14 resulting file digests and the entire derived tree must match [restored.json](restored.json) before any source is emitted. There is no fuzzy matching or in-place mode.

| B35 records | Derived behavior |
| --- | --- |
| 15, 51, 52 | Native MACF privilege denial precedes any credential grant. Both IOKit service and client open checks keep their rejection paths. |
| 53 | Launch constraint hooks and their returned errors remain active. Darwin 26 launch context fields remain available. |
| 57, 136, 151–153 | Remove executable text transformations and associated VM and timebase paths. Retain original block verification, authenticated 4 KiB hash derivation, and final page hash comparison. |
| 118 | Restore the first four exec hunks and the UBC hunk. Preserve additional exec refusals and the M1 exit-source decision. |
| 167, 172 | Remove the reviewed environment, response substitution and owner materialization changes. Existing storage restrictions remain. |
| 98 plus local hardening | Require global process signing and library validation in addition to system enforcement. Lock the startup floor, keep error panic and logging controls. |

The privilege implementation, MAC base implementation and decmpfs file match the locked Apple blobs byte for byte. Other files retain port-specific changes. This targeted review cannot certify the rest of the port, loaded policies, private drivers or the legality of any particular system image.

The [Apple macOS template](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/config/MASTER.arm64.MacOSX) and [code-signing defaults](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/bsd/kern/kern_cs.c#L88-L134) allow per-process opt-in. **This research profile deliberately enforces stronger global defaults.** Restoring the machine template alone leaves a missing config/MASTER mapping for process signing. The derived profile supplies that mapping, rejects missing MACF or either mandatory option, excludes DEBUG, and panics at startup if any of the three initial values differs from 1. These choices can reject otherwise valid macOS workflows. Compatibility remains untested.

## Offline results and cache boundary

* All eight doconf groups pass. The normalized configuration apart from the two mandatory options retains SHA-256 e8b57f4b780052bf5315c085968369ced45acf59b500a2b96425eb51acd6054f. MACF reaches BSD and security via meta_features.h and the other groups via compiler defines. The generated device table remains byte-identical.
* Invalidate all **1,086** prior object actions. Only previously pinned inputs and host tools are reused. The 6,124-file derived inventory has SHA-256 e5765414a5a3b5f22339fd45ba25007e816ab86f8b564901e76fde791fff56d8. The separately restored [public TrustCache headers](https://github.com/apple-oss-distributions/xnu/tree/aca3beaa3dfbd42498b42c5e5ce20a938e6554e5/EXTERNAL_HEADERS/TrustCache) and B32 MIG outputs are recorded separately.
* All 11 changed translation units preprocess under B31 with the reviewed configuration and the project-specific UBC flag. Their complete syntax checks stop on 17 occurrences of Apple's four-argument pointer-authentication qualifier. The locations are ucred.h, ipc_port.h and task.h. The tool accepts only the recorded errors and preserves all warning logs. No PAC declaration or operation is rewritten.
* Three arm64e Mach-O objects compile. One is the complete generated BSD device table. The other two are exact excerpts of preprocessed native definitions with external dependencies left unresolved. The privilege object calls MACF before checking the UID or grants. The startup object contains three values of 1 in its constant data section and imports panic. Object and normalized preprocessor digests are pinned in the compiler report check.
* A compatible Apple toolchain, fresh complete link, final binary inspection, signed inputs, authenticated trust loading and real negative and positive launch tests are still required. The recorded PID 1 failure predates the signed-page preparation call. Restoring enforcement supplies no missing authorization and makes no claim of PID 1 progress at runtime.

## Cold Apple build callbacks

The [native module](native.py) supplies two checked Python calls. The calling runner is responsible for its own clean checkout and Apple host, toolchain, provider, compilation-log and final link checks. This module does not start a build, change a workflow or accept a saved object cache.

~~~python
from policy_restore import native

source = rd / "unixnu/.cache/xnu-work"
obj = rd / "unixnu/build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837"
native.prepare(source, rd / "xnu", obj, report=report)
# The runner performs its complete cold compilation and both native links.
native.verify(source, obj, report=report)
~~~

Use resolved paths under a fresh disposable runner directory. Call prepare after the locked B35 header restoration and M1 differential, before any XNU compile. Keep the ordered patch list active throughout. The input contains the 6,124 files reviewed above plus exactly five separately pinned Apple TrustCache headers. The 6,129-file inventory must change from cc3eb492499e411b2e68e09598c315aa4e771ea1570cee19e21a2d67a1eab6eb to fe0cdfa03a30830a33c18b3b25f8201c5e4827914cef453721de35228387158e. The callback reserves a single-use receipt in the runner directory and replaces only the 14 reviewed files. On interruption discard the private working copy.

The first call returns SOURCE_PREPARED in the policy_restore report field. Verification rechecks that receipt, the 6,129 source files, all eight generated configurations and the precise 1,086 paths in link.filelist. Each linked object must be a regular ARM64 Mach-O file in the new tree with no hard links or pre-receipt timestamp. Five arm64e object symbol tables provide further evidence for native privilege checks, IOKit access, launch constraints, page validation and the three initialized signing globals. The OBJECTS_VERIFIED receipt identifies the complete object set by digest. Time and file checks complement the runner's separate proof of cold compilation. Both receipts keep user-space and hardware admission on HOLD.

Run the local contract checks with the WSL caches.

~~~sh
python3 -B -O -m unittest -v policy_restore.test_native policy_restore.test_restore
~~~

These tests exercise a private replica of the Apple source layout, reject a pre-existing object tree, missing original headers, stale or foreign inputs, and inspect the two real arm64e excerpts. They do not manufacture a successful full-object receipt. Verification of a complete Apple output still requires the native runner.
