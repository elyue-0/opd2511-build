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
