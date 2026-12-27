# APFS roles, capacity and saved mount observations

The five pinned images contain five independent single-volume containers.
All five volumes have role 0, no group UUID, no snapshots, no root snapshot
transaction and no Preboot sibling. The sole sealed fixture is AppCryptex.
None establishes an installed System volume or a desktop root.

## Replay

Use the integrated WSL checkout and the same local material as
[the boot-file inventory](ROOT_INPUTS.md), including its frozen
`boot-files.json` and [canonical index receipt](CANONICAL.md). The audit
accepts only the fixed fixture identities. It opens regular files read-only,
does no mounting or unlocking, and never starts a guest.

```sh
export OPD_ROOT_PATH_CAPTURES=chain OPD_DESKTOP_MEDIA=../round4/a07
python3 -B -m root_path.apfs_roles --media "$OPD_DESKTOP_MEDIA" --captures "$OPD_ROOT_PATH_CAPTURES"
python3 -B -m unittest -v root_path.test_apfs_roles
```

The JSON SHA-256 for the saved inputs is
`6b3d6057d4ccf3ab1bc9e998c624e7ba62c6b92e07d8d4783b32c2990e83194e`.
The report includes each container UUID, volume UUID, whole image digest,
selected checkpoint and individual mount receipt digest.

| Locked image | Checkpoint XID | Container blocks | Gross free blocks | Volume allocated blocks | ArmVirt observations |
| --- | ---: | ---: | ---: | ---: | --- |
| Restore ramdisk | 8 | 94,208 | 10,466 | 82,025 | Three successful mounts |
| AppCryptex | 18 | 13,312 | 2,210 | 10,578 | No capture in this set |
| macOS blank | 2 | 32,768 | 32,423 | 5 | Successful mount |
| Resolute blank | 1 | 32,768 | 32,425 | 5 | Successful mount, explicit RO message |
| Noble blank | 1 | 32,768 | 26,769 | 5 | Checkpoint order rejected, VFS return 19 |

Each block is 4 KiB. The space manager reports 42,868,736 free bytes for
the restore image and 9,052,160 for App. The audit independently compares
each chunk's free count with its allocation bitmap and their total with
the space manager's main device. It supports one direct chunk-info block,
zero reserves and zero quota. Container metadata also consumes space.
The gross free count alone gives no writable-space guarantee.

## Evidence boundaries

* [Checkpoint preflight](../offline/apfs_fixture/preflight.py) already
  validates object checksums, active checkpoint geometry and ordering.
  [The recovery reader](volume.py) follows the selected superblock to
  its single volume. [The App reader](app_seal.py) handles the extra
  reaper-list entry and verifies the sealed catalog. The new audit reuses
  these traversal primitives and compares the same volume and space fields
  across all five inputs. The applicable layouts are in the [Apple File
  System Reference](https://developer.apple.com/support/downloads/Apple-File-System-Reference.pdf),
  pages 51–69 and 159–162.
* The host files have mode 0400, and the mappings used here are read-only.
  APFS flag 1 in the volume superblock declares unencrypted data. The
  read-only-compatible feature mask is zero on all five. These fields do
  not specify guest write permissions. A sealed-volume feature is a
  separate property. App's catalog agrees with its measured `casy` root
  and lacks the OS SystemVersion, launchd and dyld paths. The restore
  version receipt identifies macOS 27.3 build 26C5035r with
  `ReleaseType=Restore`. All three blank controls have zero regular files.
* [The XNU source check](../offline/root_contract/__main__.py) establishes
  the [initial VFS allocation flags](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/bsd/vfs/vfs_subr.c#L1147).
  [The recorded md route](../platform_lab/ram.py) independently checks
  that the RAM backend lacks the read-only bit. Only the Resolute log
  explicitly describes the volume as read-only while considering an index
  rebuild. A separate [EL1 register replay](MOUNT_SAMPLE.md) recovers
  the read-only flag at the VFS_ROOT call in seven traces reaching that
  point. Later mount state remains unknown.
* In all five successful runs, the APFS log records a missing DT snapshot
  name, a failed default lookup with error 2, and named snapshot lookup
  error 81. The regular role-zero volume subsequently mounts with return
  code zero. This sequence establishes neither authentication of a root
  snapshot nor a causal link to the later PID 1 failure. The Noble control
  fails earlier, during checkpoint selection.

## Future installed-system evidence

For a conventional [installed APFS volume group](https://support.apple.com/guide/security/role-of-apple-file-system-seca6147599e/web),
test for matching nonempty group and container UUIDs on System and Data
and a Preboot role in the same container. The tests check these joins
independently of filenames and exercise mismatched containers and groups.
The signed OS catalog has directory entries for Preboot, Data and Update.
A directory entry cannot attest to the corresponding mounted volume.

A separate authorized installed-media reader would still need to bind
the selected system to its Preboot files and kernel collection, verify
the selected snapshot and [System seal](https://support.apple.com/guide/security/signed-system-volume-security-secd698747c9/web),
then check the matching build, SystemOS cryptex and effective VFS flags.
The fixture parser rejects other layouts and cannot attest to these facts.
Separate image windows in an upstream implementation need their own
evidence for each role and mount. The conventional group test alone
cannot evaluate such a configuration.
