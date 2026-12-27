# 26C5035r consumer ABI review

**The historical five-root fileset has 176 declaration gaps and zero demonstrated missing strong providers.** The 160 reserved virtual methods have matching static slot evidence. The remaining 16 private APIs have matching local declarations, names and bindings. Their cross-version semantics are unverified. This review preserves the [prelink hold](PRELINK.md) and every signing and launch condition.

## Reproduce locally

~~~sh
python3 -B -O -m unittest -v policy_restore.test_kpi
python3 -B -m policy_restore.kpi --historical
~~~

For a future cold build, use the separately verified pre-CTF collection input. Optional fileset checks take the five-root APFS + zlib collection and an independent digest.

~~~sh
python3 -B -m policy_restore.kpi \
  --noctf "$NOCTF" --sha256 "$NOCTF_SHA256" \
  --fileset "$APFS_ZLIB" --fileset-sha256 "$APFS_ZLIB_SHA256"
~~~

[The reader](kpi.py) requires the existing local Apple Git objects and stock caches. It neither opens packaged kernel credentials nor emits linker inputs or images. A completed comparison exits 2 with HOLD. Invalid evidence exits 1. Without a fileset the staged comparison is null. The reader accepts no launch instructions, does not evaluate signatures and cannot substitute for the independent build intake. No new enforced Apple binary was available for this review.

## Version and provider evidence

The local build targets XNU 12377.121.6 from [the pinned Apple source](https://github.com/apple-oss-distributions/xnu/tree/ac9718fb1af618d5ce8678d0dc6e8a58f252216f). Its embedded KPI version is 25.5.0. The 26C5035r stock KC and its kernel-resource records declare 27.3.0. All 81 direct version requirements, including 63 KPI edges, satisfy the project's inclusive range check on the relevant provider versions. The stock upper bound must never be attributed to the local kernel.

The [OSKext source](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/libkern/c%2B%2B/OSKext.cpp#L9566-L9668) resolves per-consumer libraries and versions. Its relevant dependency sections match the local tree. The checker additionally requires the request to meet the declared compatibility floor. It does not infer that range compatibility proves the implementation or that an embedded symbol-set difference caused a historical PID 1 failure.

| Provider | Compatibility floor | Highest selected request | Missing declarations | Unselected platform lines lacking native targets |
| --- | --- | --- | ---: | ---: |
| [IOKit](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/config/IOKit.arm64.MacOSX.exports) | 7.0 | 18.0.0 | 120 | 0 |
| [Libkern](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/config/Libkern.arm64.MacOSX.exports) | 8.0.0d0 | 18.0.0 | 40 | 10 alias declarations, 9 distinct targets |
| [Private](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/config/Private.arm64.MacOSX.exports) | 8.0.0b1 | 18.0.0 | 16 | 3 direct declarations |

The three Apple platform lists match the local source bytes. The precise intersection of those declarations, the stock symbol sets and each selected consumer's direct strong imports contains 176 unique names and 1,185 consumer/name pairs. All 176 have distinct external section definitions in both kernels. No missing strong external was found in the broader 1,704-name closure after resolving direct providers.

## Why both observations can hold

The pinned recipe uses an iPhoneOS SDK and deployment target together with the macOS XNU target define. [Apple's C++ header](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/libkern/libkern/c%2B%2B/OSMetaClass.h#L163-L196) selects vtable padding based on the target define. [Apple's export recipe](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/config/Makefile#L39-L53) selects extra declaration files by platform. The historical kernel has the macOS reserved slots but lacks all 176 selected declarations. Preserve the next runner's actual platform value and symbol-set prerequisite list to confirm its exact make expansion.

* Nine primary C++ vtables have 993 consecutive chained targets on each side. All slot attributes agree. 981 targets share visible symbol names. The twelve stripped stock names correspond to local D1/D0 destructor positions and remain unconfirmed by name. All 160 reserved slots match in their declaring classes.
* 159 reserved names account for 5,056 selected direct references. [Apple's 64-bit KXLD rule](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/libkern/kxld/kxld_sym.c#L117-L119) explains the remaining reserve import. The original nine consuming KEXTs have 96 occurrences of Dispatch between the adjacent base-class reserves. The audit requires that exact original arrangement and performs no substitution.
* Sixteen private API names account for 17 direct references. All declarations in Apple's buf.h, codesign.h, csr.h and aesxts.h remain present verbatim in the reviewed local sources. Source-side equality cannot establish the newer binary's type layouts, private calling semantics or authorization.
* All 5,169 selected sites retain the expected relocated targets and authentication metadata in the historical fileset. This structural observation does not execute pointer authentication. The separate AMFI stack-shift discrepancy in the broader prelink report remains open.

## Integration recommendation

1. Preserve the unmodified cold recipe for the next measurement. Archive the platform, deployment, source revision, actual symbol-set requisites, native version and both link receipts together. Run the strict native verifier and prelink checks before interpreting any ABI evidence.
2. If a later reviewed source integration needs formal KPI declarations, select only the exact platform rows backed by those direct dependencies and existing external definitions. Review private API authority and semantics independently. Preserve all group versions, compatibility floors, aliases and unrelated declarations. Importing all 449 platform rows would introduce 13 unresolved declarations referring to 12 distinct targets.
3. The read-only comparison recognizes the original nine-group baseline or exactly the reviewed 176 direct declarations as an isolated metadata delta. It rejects partial additions, aliases, changed version numbers and unrelated drift. It emits no modified metadata. The normalized baseline digest matches the historical collection, standalone, pre-CTF and diagnostic kernels.
4. Keep the current prelink gate in force. A later source change requires new reviewed build locks, a fresh link and symbol map, the complete output and policy checks, legitimate signed inputs and runtime evidence. No version substitution, registration claim or general library entitlement follows from this report.
