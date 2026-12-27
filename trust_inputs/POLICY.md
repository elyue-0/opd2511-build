# Frozen M1 security review

**Hold these binaries at their historical scope.** Preserve the M1 link results and the diskless cold diagnostic as evidence. None of the audited images qualifies for trusted user space. The review changes no kernel, grant, build control, boot argument or trust input.

From the original build checkout on WSL, with the sealed lab and source-cache directories alongside it, run

~~~sh
python3 -B -m trust_inputs.policy
python3 -B -m unittest -v trust_inputs.test_policy
~~~

The report command returns **2** after emitting the historical HOLD. An unrecognized input aborts before a report exists. The unit tests check the rejection as their expected outcome. A detached checkout can supply the saved capture directory with `--chain ../build-ci/chain` and set `OPD_TRUST_CHAIN=../build-ci/chain` for the tests. If active build scripts have since changed, use `--build` and `OPD_TRUST_BUILD` to point at a checkout of frozen commit 14ac1af. The historical checker cannot qualify another revision.

## What ran

| Evidence | Kernel SHA-256 prefix | Scope |
|---|---|---|
| Ordinary standalone from run 52076903323 | f9c8e4f5 | Linked, no user-space claim |
| Collection and pre-CTF input | 25abfcdb and 17e4266d | Native M1 from 8ae7f35c |
| Entry logger from run 52109868284 | 08f716fa | Same logger recovered byte for byte from Board and ArmVirt EFI. The archived ArmVirt positive control parks before arm_init. The Board control rejects the ArmVirt CPU. No Pad execution is evidenced. |
| Two recorded APFS failures | 8b7da3bc | Native M1 kernel UUID matches the collection and pre-CTF input. Apple recovery volume, Apple-derived components, project fileset. Both runs show two PID 1 signature errors and an EL1 panic. |
| Apple kernel collection input | d1003b51 | Distinct kernel UUID. Used for prelink inputs. The captures identify the project fileset. |

The earlier M1 static link checks measured symbol resolution and structural properties. They made no runtime security guarantee. The logger embeds the later policy code, but the observed cold path ends before BSD, MACF and PID 1. Treat any fallthrough, different boot path or new kernel as a separate admission decision.

## Findings

The locked B35 plan and apply log agree on 185 patches. The saved derive log contains 11 reversal records. All 23 differential XNU files and 12 additional source files are pinned. The checker also reuses the independent doconf projection and ties CI digests to five actual XNU products. This is a targeted policy review of 14 patch records. It cannot exclude other exceptions.

| B35 index | Frozen evidence | Decision |
|---|---|---|
| 15 | An unconditional work-interval privilege exception precedes the MACF check. All five binaries share the reviewed function prefix and still contain a later MACF call. | Blocks user-space qualification. |
| 51, 52 | The IOKit sandbox exception helper has four direct calls in each XNU. The absent Adreno driver does not remove those calls. | Blocks qualification. No runtime grant is demonstrated. |
| 53 | A conditional launch-constraint exception remains linked. Both saved input and captured argument structures and the two ADTs lack the reviewed option. | Blocks a general release. No evidence it decided either PID 1 failure. |
| 57, 136, 151–153 | Signed text compatibility and revalidation logic remains linked. No corresponding opt-in labels appear in either archived command field or ADT. The scaled clock profile alone cannot establish a text change. | Require unmodified executable content and normal page authentication. No claim about the runtime contents of every page. |
| 98 | File initializers for system, global process and global library enforcement are 1, 0 and 0. The two machine-profile declarations match Apple open-source macOS. Per-process policy and signature checks remain relevant. | Record a difference from the iOS template. This alone cannot establish relaxed macOS policy, an AMFI exemption or an active runtime value. |
| 118 | Only one exit-tracing file was reversed. Exec selection and other changes remain in the derived sources. | Review independent of trust-cache provenance. |
| 156 | All three sandbox-map files were reversed. | Exclude this patch from current findings. Other IOKit changes remain. |
| 167 | Both macOS rule tables are linked. Source defaults allow selected process environment changes and post-processing of selected policy responses. The rules do not name launchd or dyld by path or signing identifier. | Blocks qualification. No successful use is evidenced. |
| 172 | Owner data mount is absent in this build. The materialization function sits under that source guard and no corresponding named function was found in the five images. | No evidence of execution. Reassess if the storage profile changes. |

Apple's [macOS profile](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/config/MASTER.arm64.MacOSX), [iPhoneOS profile](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/config/MASTER.arm64.iPhoneOS) and [code signing implementation](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/bsd/kern/kern_cs.c#L88-L117) define the source-level comparison. No binary equivalence with a shipping Apple kernel is assumed.

A future trusted-user-space build needs a separate source and object-cache identity, preserved native denials, no policy-response substitution, and validated provenance for every boot input. It must demonstrate normal refusal paths as well as a successful authorized launch. This audit supplies no activation recipe and issues no boot authorization.

## Signed-page geometry and the recorded denial

Run the integrated tree with the original APFS image, pinned source cache, WSL clang-22 and saved trace. The check uses the existing root_path reader and pid1_trace observers.

~~~sh
python3 -B -m trust_inputs.page_geometry
~~~

The checker compiles the common eager and lazy XNU input predicate from the pinned ubc_subr.c, the original CodeDirectory declaration and three constants from cs_blobs.h. The host harness supplies only the measured scalar geometry. It compiles no policy implementation and creates no loadable kernel, signature or cache. It rechecks each original 16 KiB signature slot with SHA-256 and matches the existing pinned CMS verification receipt. No guest code runs.

| Original slice | Signed 16 KiB slots | 4 KiB pages intersecting signed bytes | Fully signed executable 4 KiB pages |
|---|---:|---:|---:|
| launchd 0x80000002 | 39 | 153 | 128 |
| launchd 0x8000000c | 39 | 153 | 128 |
| dyld 0x80000002 | 90 | 360 | 196 |
| dyld 0x8000000c | 88 | 352 | 188 |

All 640 executable pages lie wholly inside the signed range. Four partial pages and the six additional 4 KiB pages beyond codeLimit in the last signed blocks belong to read-only __LINKEDIT. The predicate rejects seven inconsistent scalar records per slice. These checks cover structural prerequisites. They do not exercise VM faults, assign permissions, or authenticate a boot.

The third capture test-6_b7wuta records the first subtype for each file. Both MACF return values are EPERM. The replay binds the images to one exec attempt and checks the error-path bytes of the loaded project XNU. This path exits before the 4 KiB preparation call. The static, loadable and engineering cache counts are all zero at both fallback and panic. These observations establish the order of the failure. They cannot identify every policy reason or predict the outcome of a future authenticated boot.

## Six kernel queries compared to the original recovery cache

In the initialized, integrated checkout run `python3 -B -m trust_inputs.lookups`. This command needs the saved ADT source reference and the test-6_b7wuta directory. It uses the original observation code with the saved translation records. It checks the HMP register pairs, recorded instruction bytes, call nesting, CDHashes, returns and final exec context against the 18 snapshots.

The two requested CDHashes match rows 755 and 41 of the unmodified rtsc companion, counted from zero. For each file the guest issued queries 1, 2 and 3. Every query returned [KERN_NOT_FOUND (56)](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/osfmk/mach/kern_return.h#L338-L340). Both MACF calls then returned EPERM.

The [pinned Apple header](https://github.com/apple-oss-distributions/xnu/blob/aca3beaa3dfbd42498b42c5e5ce20a938e6554e5/EXTERNAL_HEADERS/TrustCache/Types.h#L241-L253) groups engineering caches with static caches for selector 1. Selector 2 queries loadable caches. In that version 3 is the enum end marker. The project's Darwin 26 adaptation permits newer interface versions to handle additional selectors. The capture does not name selector 3 or prove an interface version. The guest's failure to find a match leaves recovery authorization unresolved.
