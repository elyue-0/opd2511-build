# Root mount flags at the VFS_ROOT call

Seven archived ArmVirt EL1 traces retain a register value absent from their
reduced JSON. All seven yield the same last store of `mnt_flag` by
`bsd_init` before `VFS_ROOT`. The value is **0x0480d001**.

| Evidence | Observation |
| --- | --- |
| BSD memory device | `md0`, major 3, minor 0, writable RAM backend |
| APFS completion | `md0s1` with `ramdisk` on five recovery captures and `ArmVirtBlank` on two blank controls |
| VFS flags set | `MNT_RDONLY`, `MNT_LOCAL`, `MNT_ROOTFS`, `MNT_DOVOLFS`, `MNT_JOURNALED`, `MNT_MULTILABEL` |
| VFS flags clear | `MNT_SNAPSHOT`, `MNT_NOEXEC` |
| VFS_ROOT | Returned zero, output vnode became `rootvnode` |
| Direct object bytes | Zero bytes in the first 4 KiB at the observed mount virtual address |

A read-only VFS mount can sit on writable memory. The six set bits describe
one store at an early kernel call site. They establish neither later mount
state nor executable trust. The seven observations span two historical
filesets and include repeated configurations. All are ArmVirt captures.

## Replay

Use the integrated WSL checkout with the pinned historical filesets in
`../m1-work/root-prelink/`, saved chain directories and the local
[APFS roles receipt](APFS_ROLES.md). The checker opens only saved
reports, stops, source files and two historical filesets as data. It never
starts a guest or reads user pages, devices or disk images.

```sh
export OPD_ROOT_PATH_CAPTURES=chain OPD_DESKTOP_MEDIA=../round4/a07
python3 -B -m root_path.mount_sample --media "$OPD_DESKTOP_MEDIA" --captures "$OPD_ROOT_PATH_CAPTURES"
python3 -B -m unittest -v root_path.test_mount_sample
```

The canonical JSON SHA-256 is
`48b736064a83e8532a224c7300c90480c55ee6f7db0c32e3dabeffaeac5c01c0`.
The tool reuses [the XNU source locks](../offline/root_contract/__main__.py),
[Mach-O and TTBR1 replay](../offline/stack_abi.py), [HMP field parsing](../pid1_trace/identity.py),
and the existing capture rosters. Existing full saved-chain checks remain
responsible for the complete guest setup.

## Register provenance

1. Bind each report hash to its read-only fileset and fixture identity.
   Verify the mount message buffer including volume UUID, name, checkpoint and
   completion, then require a successful mount and root vnode installation.
2. Bind the two caller PCs and the live call instructions to the kernel
   member of the fileset. Replay the saved TTBR1 paths for the mount-list
   head, return slot, globals and selected stop instructions. Cross-check
   HMP against the overlapping RSP registers at the `VFS_ROOT` entry.
3. In these exact builds `bsd_init` loads the mount-list head into X20.
   It loads a 32-bit word at offset 112, adds the root flag by bitwise OR,
   then stores W8 there. The `vfs_isrdonly` accessor tests bit zero at
   that same offset. The audit verifies every instruction from the preceding
   `IOSecureBSDRoot` return through the `VFS_ROOT` call, including the
   entire intervening `vfs_context_kernel` leaf. That leaf only computes X0.
   X8 is caller-saved, so its lifetime must be proved again on any other build.
4. X20 and X0 equal the saved mount-list head. X19 and X2 identify the kernel
   context. X1 identifies the later successful vnode output slot. Only HMP
   contains X08. Its 32-bit zero extension and the root flag are required.
5. Across the eight kernel stops from `md_mount_ret` through `init_bootstrap`,
   1,411 explicit reads cover 935,007 bytes counting repeats. No read covers
   the first 4 KiB at that mount address. This count includes only recorded
   virtual spans and makes no inference from translated pages or aliases.
   The cached `f_mntfromname` stays unknown. The volume name comes from the
   APFS log cross-checked with the volume superblock.

Apple's [BSD root handoff](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/bsd/kern/bsd_init.c#L860-L869),
[mount layout](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/bsd/sys/mount_internal.h#L104-L120),
[flag definitions](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/bsd/sys/mount.h#L269-L312)
and [read-only accessor](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/bsd/vfs/kpi_vfs.c#L487-L490)
provide a source comparison. The ABI checks use the actual pinned port filesets.

## Scope of the log messages

The ArmVirt `--volatile-platform` option supplies a RAM-backed CHRP bank
and bus ranges. Each corresponding receipt declares zero initial variables and
no persistent controller. The logged APFS flags value 1 describes an
unencrypted fixture. It cannot establish VFS read-only state.

The DT has no named root snapshot. The default snapshot lookup returned 2
and the named lookup returned 81. Mount-complete for role zero then preceded
successful VFS return. The recovered store has the snapshot bit clear.
These observations provide no proof of an authenticated system snapshot
and no cause for the later PID 1 failure.

After independent approval of a new conforming kernel, the smallest direct
observation is a four-byte `mnt_flag` read at this EL1 call, bound to that
build's accessor, X0 and the same-stop mount-list head. Rebind the head and
repeat after successful root vnode installation if persistence matters.
If a cached device path is needed, derive the new build's `mnt_vfsstat`
layout and sample only bounded, NUL-terminated kernel fields. Keep missing
or truncated values unknown. No historical offsets transfer automatically.
