# APFS and decompressor registration in the five-root fileset

The new five-root fileset (`413d4610…`) retains the storage dependencies
observed with `8b7da3bc…`. Both are mapped 4 KiB filesets for the same
26C5035r stock input. The new fileset has no runtime result in this audit.
The report keeps its registration and mount fields null.

## Static evidence

The checker binds the exact fileset, kernel report and summary digests for
each build. It uses the existing [Mach-O and chain readers](../policy_restore/prelink.py).
The four storage modules retain their UUIDs, complete prelink metadata,
executable segment digests, declared library version constraints and provider
bindings. The transitive closure of all five requested roots has 18 entries.

| Module | Bundle version | Explicit GOT entries | Initializers |
| --- | --- | ---: | ---: |
| APFS | 3288.60.7 | 655 | 2 |
| IOStorageFamily | 2.1 | 168 | 12 |
| AppleEffaceableStorage | 1.0 | 41 | 2 |
| AppleFSCompressionTypeZlib | 1.0.0 | 30 | 1 |

For each of 894 entries in the four modules' `__got` and `__auth_got`
sections, the indirect symbol table gives the requested name. The decoded
chain target must belong to the named provider and carry that symbol.
Each of the 17 module initializers must stay within the corresponding
module's executable segment. The 717 moved targets belong to XNU. The
consumer, name, provider, target segment and pointer metadata stayed equal.
This check covers explicit slots in those sections. It does not validate
every virtual dispatch, runtime pointer authentication or execution policy.

The checker resolves ten direct calls in embedded XNU, including the
development APFS probe, IOBSD publication, the wait for matching services,
VFS table insertion, mount and root vnode lookup. It checks the probe's
literal bundle identifier, resource name, matching keys, indexed registration
table and built-in type 1 destination. Five retained IOKit personalities
consume IOBSD. APFS and the compression provider both match IOResources.
The latter declares types 3, 4, 7, 8, 9, 10, 11 and 12. APFS imports include
VFS registration and compressed read/page-in. The compression provider
imports XNU's decompressor registration and unregistration routines.

## Runtime boundary

In four archived recovery traces, explicit APFS loading returned success
with the filesystem still absent from the VFS table. Only type 1 was
present at IOFindBSDRoot. The APFS fsadd call returned zero with the fifth
VFS slot allocated and the mount callback still empty. The callback was
present by IOBSD wake and remained unchanged to vfs_mountroot. All nine
expected indices in the observed 0 through 12 range were populated by the
timer stop and remained populated at the successful mount return. These
are occupancy checks. No callback or decompressor pointer is followed.

The new `_vfstbllist` starts eight bytes earlier. Use the current build's
symbols and table geometry when binding any later separately authorized
records. The decompressor array has the same address across these builds,
but its runtime state must be established independently. A successful
metadata check does not establish controller operation, root mount, signature
validation, PID 1, or UFS support. The [historical VFS flags](MOUNT_SAMPLE.md)
are also build-specific.

## Reproduction

Use the integrated WSL checkout, pinned sibling filesets and saved chain
directories. The audit accepts only the two locked builds. It does not start
a guest or access user memory, media images or devices.

```sh
python3 -B -m root_path.storage_contract --captures chain
OPD_ROOT_PATH_CAPTURES=chain python3 -B -m unittest -v root_path.test_storage_contract
```

The saved report SHA-256 is
`31d4c5d94410ada8ad8f56126929a78bd7fe9fdc6acb56264ee3ead4436cd270`.
