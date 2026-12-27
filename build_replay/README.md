# Offline build checks

## Incremental B31 peripheral compilation

Run inside the Linux checkout with the existing B31, B33, B42 and peripheral source caches.
The original command in [peripheral_contracts](../peripheral_contracts/README.md) still performs
an uncached build. To reuse objects across fresh working directories, run

```sh
python3 -B -m unittest -v build_replay.test_object_cache
python3 -B peripheral_contracts/check.py \
  --sources ../m1-work/peripheral-compat-fE83Qqik/public \
  --work ../round4/drivers --cache ../round4/drivers/b31-cache
```

Keep the cache in a private, owner-only Linux directory outside Git. The cache is for locally
generated diagnostic objects only. Its checksums detect accidental drift. They do not authenticate
an untrusted cache. Do not import third-party cache files or use these objects in an Apple link.

Each invocation stages the pinned board and vendor files into a new private directory. Clang
runs the preprocessor with the current include order, forced A840 context and VFS overlay.
The key binds the compiler path and digest, ordered options, language, environment, preprocessor
output, diagnostics and exact bytes of all selected files including B33 system headers.
The scratch path becomes the compiler working directory and staged paths are relative. System paths
remain absolute. A changed compiler, recipe, macro, active header or overlay cannot reuse an old
object. The cache rejects an unpinned compiler and time-dependent macros.

The compiler dependency list and inputs are checked again before recording a successful object.
A per-key file lock serializes concurrent builders. A single atomic replacement publishes the
object with its log and manifest. Reads verify the identity and both payload hashes. A damaged
ordinary entry is rebuilt. A redirected or shared entry is refused.

The report adds `object_cache` only when the option is present. The current diagnostic includes
37 unmodified translation units and four VFS variants. A cache hit still runs the Mach-O checks,
Apple entry import/export comparisons, GPU tables, strong/weak symbol tests and missing dependency
analysis. The sanitizer-backed host touch tests, wrong-header and static-destructor controls always
run directly. Hardware, kernel linking and Metal remain outside this check.

## Frozen links and quick regression

From the repository root run

```sh
bash build_replay/quick.sh
bash build_replay/quick.sh --workspace
python3 -B -m build_replay.catalog
```

The first command runs the M1, build and optical unit tests. The second adds the catalog,
the frozen Board/Qemu label checks and recovery controls with local inputs. It also replays
the two focused PID 1 checks when the [PID 1 trace](../pid1_trace/README.md) is present.
That replay needs the post-checkpoint capture in addition to the two prior chains.
A failed group sets a nonzero exit after independent groups finish. Inspect any unittest
skips for missing optional material. There is no guest, device, CI dispatch or private-key use.

The catalog checks the archived digests of the two CI link ZIPs and the separate prelink ZIP.
It checks each log, encrypted payload, commit, result, build status, required symbols and local
Mach-O against the receipts. It derives the full M1 source inventory from the 6,124-file B33
patched-tree manifest and the validated Apple differential. The exact cached source checkout
is `../m1-work/check-devices`. The older `check4` lacks the final VM and device changes.
The 12-file ArmCpu inventory is distinct. The diagnostic source is generated in memory.

| Input | Pinned local path under `../m1-work` | Intended use |
| --- | --- | --- |
| Ordinary standalone | `kernel/52076903323/mach.opd2511.standalone` | Threaded starts |
| Collection | `kernel/52076903323/mach.opd2511.collection` | Chained fixup audit |
| Pre-CTF | `stock/pair-1weyw4v7/mach.development.bcm2837.unstripped.noctf` | Matched fileset input |
| Terminal logger | `kernel/52109868284/mach.opd2511.entrylog` | Pre-MMU diagnostic only |

The unversioned kernels in the top-level `kernel/` directory are older. Collection and pre-CTF
have identical lengths and different hashes. The catalog rejects cross-use. With only the
artifact ZIPs and the four listed binaries, `--links-only` explicitly omits the source inventory.
The report describes the frozen builds. Changes to the current checkout need their own review.

## Apple job planning

The command below models the [Apple workflow](../.github/workflows/opd2511-xnu.yml) for local
commits without fetching, pushing, restoring a cache or dispatching a workflow.

```sh
python3 -B -m build_replay.plan --before 14ac1af --after HEAD
python3 -B -m build_replay.plan --before 8ae7f35 --after 1505c6d --require-entrylog
```

Use the actual previous branch tip for a multi-commit push. The planner checks the recorded
workflow and Python selection functions against the audited job. A changed selector needs
review. The prediction assumes GitHub delivers the event and the runner provides the required
tools. `--dispatch` models a manual run. `--require-entrylog` exits 2 if that event omits the
logger. The logger is selected only for a push whose **last commit** changes
`m1/diagnostic.py` or `m1/entry_log/`. A one-commit peripheral-only push omits the kernel.
Changes solely to the B35–B42 base directories do not select this workflow.

Both reports recorded Xcode 26.6 (17F113), SDK build 23F81a, Apple Clang 21.0.0,
LLVM objcopy 20.1.8 and Python 3.14.7 on the Intel runner. The v2 key covers the B35, B36,
B37, B39, B40, B40-intel, B41 and B42 trees, absolute runner/developer paths and version output.
It uses historical identifiers for the format. Changes to `m1/cache.py` or `m1/provider.py`
require an explicit compatibility review. A restored seal still needs the full input inventory
check and separate provider handling. Local evidence establishes no live remote cache state.

Across both original collection logs there are 929 CC, 129 C++ and 28 AS records **per job**,
with matching object sets. The 23 explicitly invalidated objects all appear in those sets.
Each standalone pass logged a relink with no object compilation. CI 52109868284 additionally
assembled only `start.o` for entrylog. Base reuse therefore cannot be treated as a guarantee
that the initial collection pass will compile only the 23 explicitly removed objects.

## Why the collection rebuilt

The shared `config/MASTER` change in 8ae7f35 invalidated the generated Makefile in all
eight components. Each generated rule makes every component object depend on the
first Makefile. The upstream configuration generator rewrites that file even for
identical content. The effect is visible in the eight configuration deltas in both
collection logs.

To test a more selective generation policy entirely inside a new WSL scratch directory, run

```sh
python3 -B -m build_replay.doconf --work ../round4/config-check
```

This uses the pinned host config tool under `../m1-work/doconf-gcmexvSY`, the original
B33 MASTER, the verified M1 checkout, csh, unifdef, GNU make, LLVM 22 and the diagnostic
CI ZIP. The original doconf runs on all eight components for both inputs and again on
the unchanged input. Prior Makefile and ioconf.c copies are retained only when the
regenerated bytes and permissions match. All 130 generated header files and all eight
Makefiles have identical contents for the two profiles. The combined object names
equal the 1,086 Apple compile actions. Only BSD includes ioconf.o in its object list.

A focused GNU make check uses the two BSD table dependencies and real arm64e compilation.
It verifies an initial compile, a recompile after the changed table, and an up-to-date
repeat. The generated object loses exactly the three deferred initializer references.
No dependency is removed. This experiment leaves the Apple job unchanged. A runner
trial would still need the original full source, compiler flags, header dependencies,
forced BSD regeneration, provider verification and all per-mode binary audits. The host
experiment establishes no count of objects saved on an Apple runner.

See [Apple build recovery](runner.md) for the six GitHub ZIPs, their expiry and the scope of the checks.
