# Reuse the B32 Mach interface generator

The WSL build can generate all 41 active C source targets in the pinned
`osfmk/mach/Makefile` without an Apple SDK. This runs the existing B32 MIG wrapper
and migcom with B31 as the arm64e preprocessor. It does not compile the generated
C files or load them into a kernel.

```sh
python3 -B -m build_replay.mig --cache ../round4/a12/mig-cache > /tmp/opd-mig-result.json
export OPD_MIG_ROOT="$(python3 -B -c 'import json; print(json.load(open("/tmp/opd-mig-result.json"))["include_root"])')"
python3 -B -m unittest -v build_replay.test_mig
```

For a local preprocessing test that needs `mach/resource_notify.h`, add the reported
include root using `-I"$OPD_MIG_ROOT"`. Keep it scoped to that check. Avoid a global
include path or an overlay of existing SDK or kernel headers. Use a separate private
cache directory outside the Git checkout. The command always requires the frozen
M1 source tree, three reference kernels, B31, B32 and llvm-nm-22.

## Inputs and checks

- The script checks the complete 6,124-file M1 source inventory and all three host
  executable digests. It reads the original kernel sender and server flag lists
  from `makedefs/MakeInc.def`, including the 1,024-byte sender stack limit and
  `-mach_msg2` on the server side. It passes the public target and required kernel
  defines to the preprocessor. The `KERNEL_PRIVATE` definition is necessary for
  the UPL interface.
- It reads 21 `MIG_KUSRC` and 20 `MIG_KSSRC` entries from the Makefile. Each
  invocation generates a header and one C file. The list `MIG_KSHDRS` additionally
  mentions `host_security_server.h` without a corresponding active C source
  generation rule. The tool reports this distinction. It does not install headers.
- Pipe failure is checked for each preprocessor and generator pair. The upstream
  VM sanitization adoption check runs over the server list. All 82 files have
  pinned inventory digest `1e87150b795c40673ba3628079b7731c967834c5a1c6e5ab9ba07d8caee9ee68`.
  The resource notification header matches the independent single-target run.
- A locked writer publishes a complete verified directory by renaming it within
  the private cache. The key covers the source and tool digests, generation script,
  flags, exact targets and expected output inventory. A hit still checks every file,
  the exact directory listing, the upstream VM check and all three reference kernels.
  Corrupted, redirected or incomplete results fail. Use a fresh private cache
  directory to regenerate without damaging the evidence.

## Link evidence boundary

All three reference binaries expose the same 77 of 88 distinct sender names and 16 of
20 subsystem names. All six resource notification sender names are present. The JSON
lists the unmatched names. An absent symbol can reflect link selection or visibility.
A matched name proves neither parameter layout nor functional compatibility. The
local flag subset is for reproducible generation of these frozen files. It does not
claim exact equivalence to the full Apple compiler invocation.
