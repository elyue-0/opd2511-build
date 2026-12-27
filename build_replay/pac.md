# Four-argument Clang compatibility

## Result on 2026-12-27

No checked public upstream release or installed WSL compiler accepted the exact
[B40 synthetic probe](../b40-intel/pac_probe.c). The fourth argument requests
authentication of null pointers. Substituting a three-argument qualifier would change
the meaning. No compiler, XNU source, assembly directive or IR attribute was edited.

The current [Clang qualifier documentation](https://clang.llvm.org/docs/PointerAuthentication.html)
describes three operands. The [LLVM release list](https://github.com/llvm/llvm-project/releases)
identified 23.1.8 at this check. The table links the actual parser and semantic implementation
at immutable revisions. These public source checks are separate from binary execution.

| Source inspected | Argument-count check | Null authentication in this type qualifier |
| --- | --- | --- |
| LLVM 23.1.8 | [Three maximum](https://github.com/llvm/llvm-project/blob/8bd1f7f0e77138b8a5a310dd1d74e74510aa32a3/clang/lib/Parse/ParseDecl.cpp#L3203-L3205) | [Fixed false](https://github.com/llvm/llvm-project/blob/8bd1f7f0e77138b8a5a310dd1d74e74510aa32a3/clang/lib/Sema/SemaType.cpp#L8643-L8698) |
| LLVM main snapshot | [Three maximum](https://github.com/llvm/llvm-project/blob/9ea26c91c8d4f8dd1b6e9b35b917ab52fabae524/clang/lib/Parse/ParseDecl.cpp#L3233-L3235) | [Fixed false](https://github.com/llvm/llvm-project/blob/9ea26c91c8d4f8dd1b6e9b35b917ab52fabae524/clang/lib/Sema/SemaType.cpp#L8953-L9008) |
| Swift 6.4.2 release fork | [Three maximum](https://github.com/swiftlang/llvm-project/blob/fb5f84d903a3b4e7aea15cd5666598a46f56c833/clang/lib/Parse/ParseDecl.cpp#L3352-L3354) | [Fixed false](https://github.com/swiftlang/llvm-project/blob/fb5f84d903a3b4e7aea15cd5666598a46f56c833/clang/lib/Sema/SemaType.cpp#L8475-L8541) |
| Swift next snapshot | [Three maximum](https://github.com/swiftlang/llvm-project/blob/9154d2e9ce59e365745905589307ee553b1f6859/clang/lib/Parse/ParseDecl.cpp#L3411-L3413) | [Fixed false](https://github.com/swiftlang/llvm-project/blob/9154d2e9ce59e365745905589307ee553b1f6859/clang/lib/Sema/SemaType.cpp#L9056-L9122) |
| LLVM Apple staging snapshot | [Three maximum in Sema](https://github.com/llvm/llvm-project-staging/blob/cc926dc3a87af7023aa9b6c392347a0a8ed6949b/clang/lib/Sema/SemaType.cpp#L7924-L7938) | No fourth argument accepted |

This check covers these snapshots. It makes no statement about every private or future toolchain.

## Run the checks

From the checkout root, use the existing WSL evidence and Python 3.11 or later.

```sh
python3 -B -m build_replay.pac
python3 -B -m unittest -v build_replay.test_pac
python3 -B -m build_replay.pac --probes-only --compiler /usr/bin/clang-22 --require-compatible
```

The last command **exits 2** on this host. A successful evidence replay without
`--require-compatible` does not qualify a compiler. Inspect `candidate_found` and
`meets_probe_contract`. The two historical fixture tests explicitly skip when the
Apple log supplement is absent. The full replay requires that supplement.

| Check | Ubuntu Clang 22.1.8 | B31 Clang 24.0.0git |
| --- | --- | --- |
| B40 C and B34 C at O0 and O2 | Four-argument qualifier rejected | Same |
| B34 invalid option | Fails at argument count, option never evaluated | Same |
| B34 XNU builtins | Missing | Compiled, subtype `0x80000002` |
| Original Apple assembly | Kernel ABI directive unsupported | Same |
| Code generation from original Apple IR | Darwin stack probe unsupported | Same |

`--retry-codegen` explicitly repeats the two failing Apple backend trials at each
optimization level. The default run avoids these already known backend failures.
LLVM 22 accepts the original text through `llvm-as-22` and `opt-22 -passes=verify`
at both levels. This yields verified bitcode without generating a native object.

The stronger B34 probe checks dynamic and literal stores, authenticated loads,
address-specific re-signing during copies, the ordinary-null control and rejection
of an invalid option specifically. O0 uses an outlined assignment helper, O2 inlines
it. The negative control distinguishes a rejected option from a compiler that never
parsed that argument. These tests complement the existing B40 compile and IR steps.

The kernel evidence checks the exact `OS_PTRAUTH_SIGNED_PTR_AUTH_NULL` use in the
pinned `ucred` definition and the linked initialization, read and clear operations in
the three historical Apple XNU binaries. Their three function bodies match across
all modes. They contain 15, 12 and 19 instructions respectively. The clear operation
signs a literal null before storing it. The read includes an authentication failure
trap. All three kernel headers carry subtype `0xc0000002`. A low-24-bit comparison
alone cannot establish that a local object has this kernel ABI. This is static
instruction evidence. It makes no claim about execution on the board.

## Recover the B34 inputs

[Job 160809559442](https://github.com/elyue-0/opd2511-build/actions/runs/52009895500/job/160809559442)
ran on an arm64 macOS host with Xcode 26.6, build 17F113 and Apple Clang 21.0.0.
The later M1 links used the Intel runner. B34 logged the synthetic IR and assembly,
object digests, option-specific rejection and XNU builtin pass. No Apple object
files were uploaded by this workflow. Its stdout hashes are evidence of that run.

The four replay files are in `../round4/a12/pac` or an explicit `--archive` directory.
Recover them from that job's output by removing the timestamps and trailing horizontal
whitespace, keeping LF endings and one final LF. For each optimization marker
`B34_PAC_COMPILE_O{0,2}_PASS`, retain the LLVM text from the module ID up to the
first `.build_version` line, excluding that line. Retain assembly from that directive
through `.subsections_via_symbols` inclusive. Name the two pairs `pac-O0.ll`,
`pac-O0.s`, `pac-O2.ll` and `pac-O2.s`. Both kernel ABI directives remain in each
assembly file. The script verifies all four SHA-256 values before use.
It reads the three synthetic C examples directly from the pinned
[B34 workflow](../.github/workflows/b34-apple-clang.yml). Never load compiler commands
from job logs. No Apple SDK, provider source, private key or user data is needed.

## Proposed integration and failure handling

No workflow changes are active. On a provisioned Apple host a single additional
command after the existing B40 gate can collect the probe report.

```sh
python3 -B -m build_replay.pac --probes-only \
  --compiler "$(xcrun --sdk iphoneos --find clang)"
```

Evaluate in report-only mode first. The new command has not run on that Apple host.
Compare the full object subtype, B34 IR, assembly and invalid-option diagnostics before
promoting `--require-compatible` to a mandatory gate. Preserve the existing Xcode,
SDK, lipo, nm, B40, provider and final per-mode checks throughout. A different compiler
or a changed probe must produce fresh results. No synthetic result authorizes a boot.

| Change or failure | Smallest useful recheck | Conditions for wider work |
| --- | --- | --- |
| Host-only test or documentation | Local unit checks and [range prediction](README.md) | No Apple work unless actual target inputs changed. |
| Compiler, SDK, target, deployment or PAC source | Original B34/B40 on the intended host before cache restoration | Hold on a missing tool, changed ABI or semantic failure. Re-evaluate the base key for any toolchain change. |
| Failed cache download | Isolate the partial restore and retry the same key once | A miss takes the cold path. An invalid seal needs diagnosis before any reuse. |
| B35–B42, active provider or seal input | Compare locked trees, path, version stream and format compatibility | Rebuild the base if compatibility changed. Keep the independent local provider verification. |
| M1 config or headers | Replay [doconf and table checks](README.md#why-the-collection-rebuilt) and current source inventory | Keep all dependencies. Consider retaining generated timestamps only after byte and permission equality. Compare full Apple receipts before adopting any optimization. |
| Logger-only edit | Verify ordinary mode success in the same disposable job, rebuild start.o and relink the logger | Earlier runs lack the sealed full object workspace. A fresh job must still produce and audit ordinary modes. |
| Peripheral failure | Inspect the four independent reports and run local object tests | A verified peripheral-only change can omit kernel links. Preserve all link evidence if the failure occurred in a mixed job. |
| Missing or mismatched ZIP | Check same run, attempt, byte length, GitHub digest, mode status and paired prelink report | Retry retrieval while available. Never pair another attempt or accept an aggregate pass in place of a missing mode. |

The two Apple collection logs each show 1,086 compiler actions, even with a base
cache hit. Their subsequent standalone stage performed no object compilation. The
diagnostic link assembled only start.o. This is an observed same-job optimization.
No cross-job logger-only object cache is demonstrated. See [recovery and the isolated
push-range proposal](runner.md) for the independent control paths.
