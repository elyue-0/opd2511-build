# PID 1 failure evidence on ArmVirt

The [recovery fixup inventory](DYLD_PAGES.md) extends the import-name and page geometry checks with a read-only slot comparison.

Run from this repository in WSL with the original or restored inputs.

```sh
python3 -B -m pid1_trace.historical
python3 -B -m pid1_trace.test_reason
```

Both commands accept `--chain PATH` for the capture directory. The first also
accepts `--kernel PATH`, defaulting to the checked 26C5035r diagnostic collection
at `../m1-work/root-prelink/apfs-w08yv6tg/kernel.macho`. They do not run QEMU.
The second command requires the new `chain/test-6_b7wuta` capture, which
postdates the 21:30 checkpoint. Run the project's full saved-chain replay
separately to verify all page tables and the boot path. The focused test here
authenticates the original report and files, then mutates only in-memory copies.

## Evidence from the two earlier captures

The digest-pinned `test-mcuwef85` and `test-ukjspwvx` records end at EL1 in
`_panic` at `0xfffffff00c2027e4`. Their caller at `0xfffffff00c26e1fc` is the
branch in `_psignal_internal.cold.4` immediately after storing the arguments to
the unexpected SIGKILL panic. The prior JSON omitted the variadic arguments.
Both HMP register files retain the five source registers used at that branch.
The compiled instructions store the following Darwin arm64 arguments.

| SP offset | Source | Field |
| --- | --- | --- |
| 0 | X22 | Process name pointer, never followed |
| 8 | X8 | Empty string or CS_KILLED marker |
| 16 | W11, zero-extended | Reason namespace |
| 24 | X9 | Reason code |
| 32 | X10 | Description pointer or the literal for no description |

These registers indicate namespace 9 and code 8 on both timebases. The older
records contain neither a stack read nor an `os_reason` read. The tool checks
19 static branch targets in the matching fileset. This does not establish that
every site executed. In particular, the Mach-O image activator dispatch is
indirect. The 752-byte distance from fallback entry SP to panic SP agrees with
the five reviewed frame sizes and the tail branch in `_psignal_with_reason`.

## Direct reads at the new stop

`platform_lab.trust_trace` calls the observers at the same panic entry before
the prologue. `reason.observe` checks the code, format and five stack slots,
then independently reads the two scalar fields of the kernel reason object.
`reason.from_hmp` cross-checks their source registers. `exec_context.observe_exec`
checks four saved frame pointers at fixed offsets. It requires repeated copies
of the same image and process pointers before reading three fields of
`struct image_params`. It never follows the pending signing error pointer,
reads return addresses, or accesses user strings.

The new capture directly confirms `OS_REASON_EXEC` (9) and
`EXEC_EXIT_REASON_SECURITY_POLICY` (8). It records `ip_mac_return = 1` with a
pending `ip_cs_error` and no CS_KILLED marker in the panic arguments.
The marker's absence is consistent with XNU's unexpected-failure branch.

| Evidence | Interpretation and source in the paired XNU tree |
| --- | --- |
| First development-path lookup returned 2 | ENOENT in `bsd/sys/errno.h`. The next attempt is `/sbin/launchd` |
| MACF and PID 1 signature checks returned 1 for both files | EPERM. See `security/mac_vfs.c:1316–1378` and `bsd/kern/ubc_subr.c:4893–4904,5202–5205` |
| Both Mach-O log entries reported 4 | LOAD_FAILURE in `bsd/kern/mach_loader.h:140`, from `mach_loader.c:3896–3913`. It is a loader status |
| Exec policy errno was 1 while a signing error was pending | `bsd/kern/kern_exec.c:8032,11352–11367` examines the MAC result first. The saved signing error does not supply the final reason on this path |
| SIGKILL with namespace 9 and code 8 | `bsd/sys/reason.h:153,327`, `bsd/kern/kern_exec.c:11563–11578` and `bsd/kern/kern_sig.c:2081–2094` |

The diagnostic result remains an EL1 denial. It supplies no evidence of
userspace execution, physical-device execution or authorization to load a
trust cache. An authenticated boot input accepted by the guest remains a
separate dependency.

## Independent EL0 observer test

Run `python3 -B -m pid1_trace.test_el0` in WSL with GNU AArch64 binutils and
qemu-system-aarch64. Optional `--work PATH` places the private temporary
directory under an existing local folder. The test builds only [smoke.S](smoke.S)
and runs a 64 MiB, single-CPU, diskless TCG guest with private Unix sockets.
No firmware or Apple input is needed. A hardware breakpoint stops at a user
VA of `0x123445678bf0`. The four-level TTBR0 walk maps it to `0x40081bf0`.
The observer compares the 64 bytes fetched through the virtual and physical
interfaces, checks the expected digest and steps a single `mov x0, sp`.
It requires PC to advance by four, X0 to change to the previous SP and all
other sampled registers to stay unchanged. The report retains the digests,
first instruction word and translation path. It does not retain user buffers.
Replay checks the record and rejects 28 in-memory mutations. The caller is
responsible for sealing any saved capture and the original guest inputs.

This confirms the observer on the small test program only. Every such report
sets `pid1_observed` and `boot_demonstrated` to false. See the
[recovery support review](RECOVERY.md) for the remaining trust dependency.

## Connecting both MACF checks to the same exec

Run `python3 -B -m pid1_trace.test_identity --apfs` on the frozen fileset and
`test-6_b7wuta`. The same `--chain` and `--kernel` options apply. Omitting
`--apfs` uses the pinned, previously measured signatures without opening the
volume. The APFS option uses root_path.volume to read the original protected
file offline. `python3 -B -m pid1_trace.entry_profile` emits the two measured
entry layouts and digests separately. Neither command starts a guest.

In the matched fileset, `_load_code_signature+0x2f8` loads W26 and W27 from
the linkedit command at offsets 8 and 12. Both registers survive the normal
read path through `_ubc_cs_blob_add` and the MAC call. The call does not
receive the signature offset as a formal argument. These are preserved
registers, matched to the LC_CODE_SIGNATURE command of each complete
digest-pinned FAT file. Allocation here means the full LC_CODE_SIGNATURE size,
including padding. It can exceed the signed SuperBlob's declared size.

| Observed arm64e subtype 0x80000002 | Data offset | Allocation | Entry before slide |
| --- | ---: | ---: | --- |
| /sbin/launchd | 0x98480 | 0x5d50 | LC_MAIN at 0x100016a90 |
| /usr/lib/dyld | 0x167270 | 0x52c0 | LC_UNIXTHREAD at 0x4bf0 |

X26 occurs in both RSP and HMP at both stops per file. X27 occurs only
in HMP, once on entry and once on return. On each MAC entry HMP X2 is
the image_params argument and matches X23 in both interfaces. Both calls
share the exact image_params pointer saved twice in the later panic frames.
The vnode arguments differ. The observer also replays the saved TTBR1 paths
for the instructions and stack fields. It never follows a vnode, inspects an
entitlement or processes a signed return address.

The caller of `identity.observe(raw, data, base, profiles=None)` authenticates
the capture and fileset, checks the panic frame chain, and verifies nested
query identities and return values. Supply the freshly parsed
`entry_profile.profile()["files"]` to compare the static pins to the volume.
See bsd/kern/mach_loader.c lines 3858–3913 and bsd/kern/ubc_subr.c lines
4766–4776 and 4893–4904 in the paired XNU. Mach loader lines 3060–3062 and
3504–3518 explain why a successful first user instruction would belong to
dyld. The two EL1 denials provide no such observation.

## Future first instruction of the new thread

`first_user.Probe` is an optional observer for this exact fileset. It has no
connection to the existing boot path and cannot launch a guest. Run
`python3 -B -m pid1_trace.test_first_user` for symbol and instruction checks
and a rejection test using the authenticated failed capture. The test accepts
`--chain` and `--kernel`. The macOS success path has **no live validation**.
No synthetic acceptance result has been used in place of a guest observation.

The [policy review](../trust_inputs/POLICY.md) holds the historical fileset
at its diagnostic scope. A future user-space run needs a separately qualified
build and a fresh review of every code and layout pin in this observer.
The caller retains the entire boot trace, every breakpoint and the saved-file
manifest. Check the normal
InitTrace and trust_trace preconditions, a single CPU and 4 GiB ArmVirt RAM.
Use one observer instance per run and a separate instance for replay.

1. Resolve all `first_user.SYMBOLS` from the fileset. After the second MAC
   callback returns, pass the ordered stages through `tc_mac_01_ret`, the
   sample rows and a same-run `raw(filename)` reader to `Probe.arm`. Preserve
   all failure and panic stops. The current trace is ineligible because both
   calls returned EPERM.
2. At the returned EL1 PC, call `entry(mem, regs)`. It checks the caller of
   thread_setentrypoint, the load result, the derived dyld slide and the
   saved new thread, process and image_params. Keep the observer's next
   address as an EL1 breakpoint. The caller must continue verifying each
   kernel stop, live instruction and translation record.
3. Run `signature(mem, regs)` at process_signature entry, then
   `returned(regs)` at its normal return. These two stops check PID 1, the
   new thread, pending errors and W0. Only then watch the resulting user VA.
   In the paired XNU, bsd/kern/kern_exec.c lines 6008–6032 and 6187–6284
   replace the original process and task before finishing policy checks.
   The original fallback process pointer need not survive this transition.
4. Dispatch the user stop separately from the TTBR1 kernel monitor. After
   removing the breakpoint call `observe(g, q, phys)` with the two debugger
   connections and a bounded physical RAM reader such as `advance.Walk.phys`.
   The observer reads only the entry window and its TTBR0 descriptors.
   It checks TPIDR_EL1 against the target thread, two independent memory
   views, the pinned dyld fingerprint and the result of a single instruction.
   If any precondition fails, retain a diagnostic hold. On saved data, repeat
   steps 1–3 with the authenticated kernel records and use `replay(row)` in
   place of `observe`.

Even a successful observation here would establish only initial dyld
execution. Launchd initialization, service startup and a usable desktop each
need later evidence.

## dyld and 4 KiB VM pages

Run these commands with the original archive, the offline APFS packages
and the saved `test-6_b7wuta` guest. The first accepts `--chain` and
`--kernel` as above. The second uses detached copies of the launchd
chained-start metadata for ten negative controls.

```sh
python3 -B -m pid1_trace.dyld_layout
python3 -B -m unittest -v pid1_trace.test_dyld_layout
```

The checker binds the same volume digest and size to the saved guest. A
read-only walk found 819 directories including the root, 1,388 regular files
and 519 links. No entry name starts with `dyld_shared_cache`. This finding
covers the one mounted image. It says nothing about another volume, an
Ignition payload or later mounts.

The [root_path dependency walk](../root_path/README.md) resolves 57 files
from launchd using non-weak edges. For the observed subtype 0x80000002, all
161 segments containing chained starts use 16 KiB units and format 12. All
182 covered pages have a start. The reader validates only header geometry,
the segment's mapped and file-backed sizes and the first location per page.
It uses the [Apple chained-start layout](https://github.com/apple-oss-distributions/dyld/blob/fd8d0c4d52320ebf64db34f3cb280310d905c5ae/include/mach-o/fixup-chains.h#L37-L77).
It does not traverse pointers, process symbols or repeat CMS verification.

In the same run, two TTBR1 walks at `_bsd_init` confirm page shift 12 and
page size 4,096. The pinned XNU instructions at `_map_with_linking_np+0x420`
compare the request's page size to the runtime page size. A 16 KiB request
reaching that branch would fail. The corresponding local source is
bsd/vm/vm_unix.c lines 2584–2589 and 2770–2779. Compare
[Apple's size check](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/bsd/vm/vm_unix.c#L2485-L2490).

There is no evidence that the guest issued this syscall. In public
dyld-1378, [macOS without a mapped shared cache](https://github.com/apple-oss-distributions/dyld/blob/fd8d0c4d52320ebf64db34f3cb280310d905c5ae/dyld/DyldProcessConfig.cpp#L189-L193)
does not request this form of page-in linking. The loader also has an
[in-process path after a failed kernel request](https://github.com/apple-oss-distributions/dyld/blob/fd8d0c4d52320ebf64db34f3cb280310d905c5ae/dyld/Loader.cpp#L2106-L2114).
[PID 1 handles specific Ignition errors differently](https://github.com/apple-oss-distributions/dyld/blob/fd8d0c4d52320ebf64db34f3cb280310d905c5ae/dyld/DyldProcessConfig.cpp#L1210-L1229).
The original disk contains dyld-27200.1 and libxpc-3298.60.14. Those public
source paths are hypotheses for later observation. The present capture
stops at EL1, before any shared-cache lookup by dyld, and gives no reason
to change the kernel's validation.
