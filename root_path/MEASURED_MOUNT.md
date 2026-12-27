# Measured ArmVirt recovery mount

The complete `test-nmw420yp` report
`b7cab2b432546e20ebc712a754d7b67356a3d5936124f9f13a0965719329608f`
binds the 413d4610 fileset to the original 368 MiB Restore volume on the
native19 clock. The [earlier static audit](STORAGE_CONTRACT.md) remains
unchanged. This replay reaches root vnode installation at EL1 and makes
no inference about subsequent PID 1 execution or the tablet.

| Kernel observation | Evidence |
| --- | --- |
| APFS load probe | Status 0, four registered filesystems, APFS absent |
| IOBSD matching | Same lock and event at wait and wake |
| APFS insertion | Fifth slot, fsadd returned 0, mount callback still absent |
| Notification and wake | Mount callback present at wake and retained to vfs_mountroot |
| Decompressors in slots 0 through 12 | Empty at vfsinit, only 1 at IOFindBSDRoot, then 1, 3, 4, 7, 8, 9, 10, 11 and 12 at timer and mount return |
| Root | md0s1 ramdisk, mount return 0, VFS_ROOT returned 0, output vnode installed |
| Last early mount flag store | 0x0480d001, read-only and root bits set, snapshot and noexec bits clear |

Both call displacements in the [X08 lifetime](MOUNT_SAMPLE.md) changed.
The replay checks the new instructions and their resolved targets, binds
the mount argument to the live list head and matches the saved call to the
kernel member. The store value is inferred from the preserved EL1 register.
Direct mount bytes and later read-only state remain unknown. Occupancy
alone does not prove callback execution.

The optional incomplete `test-vh31_rc_` control has a separate digest
over 60 named files, including partial.json. It cannot satisfy the
complete report check. This replay uses 18 pre-PID 1 stops with 585
translated chunks in each trace. It opens no guest connection or user pages.
The test compares the completed result to the four matching historical
compression profiles in the two previous receipts.

```sh
export OPD_DESKTOP_MEDIA=../round4/a07 OPD_ROOT_PATH_CAPTURES=chain
python3 -B -m root_path.measured_mount --media "$OPD_DESKTOP_MEDIA" --control
python3 -B -m unittest -v root_path.test_measured_mount
```

With the optional control, the JSON SHA-256 is
`30340547a3c6555fd2a2dea94534300c5d86869d8d9bff82b9ce9222ec5b72d8`.
