# Apple host metadata probe for 26C5035r

A possible independent control requires an authorized Apple silicon Mac with
[virtualization available](https://developer.apple.com/documentation/virtualization/vzvirtualmachine/issupported),
an existing local restore image and an app authorized for
[restore metadata loading](https://developer.apple.com/documentation/virtualization/vzmacosrestoreimage).
The image read requires the `com.apple.security.virtualization` entitlement.
This probe neither signs itself nor changes entitlements. It creates no VM, storage, guest
identity or installer. A positive metadata result leaves the execution control outstanding.

The [project's existing CI](../../.github/workflows/opd2511-xnu.yml) targets Intel.
Other [build jobs](../../.github/workflows/b35-native-xnu.yml) use `macos-26`.
[GitHub's hosted runner specifications](https://docs.github.com/en/actions/reference/runners/github-hosted-runners)
identify the latter as an arm64 VM and exclude nested virtualization on hosted macOS.
Neither hosted label supplies a macOS guest runtime control.

## Read-only use on a separate authorized host

For host-only use, compile this file as a native macOS command-line target with
Swift 5 language mode and deployment target 13.0 or later. Run the executable without
arguments. A JSON status of `host_only` reports virtualization availability and the
framework's [CPU](https://developer.apple.com/documentation/virtualization/vzvirtualmachineconfiguration/maximumallowedcpucount)
and [memory](https://developer.apple.com/documentation/virtualization/vzvirtualmachineconfiguration/maximumallowedmemorysize)
limits. These limits do not reserve resources or measure available RAM.

Only an appropriately entitled build should use `--ipsw /absolute/path/to/existing.ipsw`.
Supply an already complete local file outside managed or cloud storage. The
[local reader](https://developer.apple.com/documentation/virtualization/vzmacosrestoreimage/image(from:))
is the only restore API called. A metadata load failure is inconclusive. No path,
serial, model representation or exception text is printed. Read the JSON status,
since process exit alone carries no compatibility result.

`release_and_sdk_compatible` requires macOS 27.3.0 build 26C5035r in the image,
[image support](https://developer.apple.com/documentation/virtualization/vzmacosrestoreimage/issupported),
a [jointly supported configuration](https://developer.apple.com/documentation/virtualization/vzmacosrestoreimage/mostfeaturefulsupportedconfiguration),
a [supported model](https://developer.apple.com/documentation/virtualization/vzmachardwaremodel/issupported)
and sufficient limits for both sets of minima. The probe compares the host release
against 13.0.0 separately. The [three pinned VirtualMac2,1 identities](../../trust_inputs/README.md)
declare two CPUs and 4,096 MiB. The selected
[configuration](https://developer.apple.com/documentation/virtualization/vzmacosconfigurationrequirements)
may specify different minima. The report preserves that distinction. It never infers
VirtualMac2,1 identity, archive authenticity, trust acceptance or PID 1 execution.

## Offline verification

```sh
export OPD_VZ_MANIFEST="$(python3 -B -c 'from offline.apfs_fixture import inputs; print(inputs.APPLE / "BuildManifest.plist")')"
python3 -B -Werror -m unittest -v pid1_trace.vz_host.test_probe
```

Four tests inspect source structure. The optional fifth verifies the pinned local
manifest, identity indices 65, 131 and 197, guest release and resource floors.
These source checks give no execution evidence. A [separate SDK build](../../build_host/vz_compile/README.md)
compiled and linked both architectures on an Intel runner. It did not run the probe or load an IPSW.

## Check the original 26C5035r media before a host comparison

[restore_inputs.py](restore_inputs.py) uses Python 3.11 or later on macOS or Linux. It opens regular files read-only. Neither mode fetches media, extracts archive members to disk, invokes Virtualization, changes platform policy or starts a guest.

The WSL check reuses the [same saved index and manifest](../../root_path/IDENTITY_ROLES.md). From the repository root run

~~~sh
export OPD_VZ_INDEX=$(realpath ../round4/a06/central-index.json)
export OPD_VZ_MANIFEST=$(realpath ../m1-work/stock/ipsw/26C5035r/BuildManifest.plist)
python3 -B -S -m pid1_trace.vz_host.restore_inputs --saved "$OPD_VZ_INDEX" "$OPD_VZ_MANIFEST"
python3 -B -S -Werror -m unittest pid1_trace.vz_host.test_restore_inputs pid1_trace.vz_host.test_probe
~~~

The [archived result](saved-26C5035r.json) is SAVED_INDEX_ONLY. Its whole-file measurement is null. The index contains 1,801 paths. Of 198 identities, the three VirtualMac2,1 rows reference 30 distinct paths, accounting for 22,787,171,099 packed bytes. That number describes a union of declarations. The union cannot replace an IPSW.

| Slot | Variant | Roles | Member names | Paths with multiple distinct role digests |
| ---: | --- | ---: | ---: | --- |
| 65 | Erase | 31 | 28 | Logo, device tree, kernel |
| 131 | Update | 31 | 28 | Logo, device tree, kernel |
| 197 | macOS Customer | 21 | 20 | Device tree |

The two installation variants require different restore disks and their respective trust-cache companions. The Customer variant omits the restore disk, restore kernel and restore trust cache. Even where a member name is shared, the normal and restore roles retain different manifest digests. No role substitution follows from these observations.

For an existing, complete local archive use the following optional command.

~~~sh
python3 -B -S pid1_trace/vz_host/restore_inputs.py --ipsw "$LOCAL_IPSW"
~~~

[IPSW.dev](https://ipsw.dev/build/26C5035r) and [the VirtualMac listing](https://www.ipsw.io/download/VirtualMac2%2C1/26C5035r) list SHA-256 1f372fa17c2a6c7e10fd135213b928028e9fbe73d54b949deb6c04bea57c93fa for UniversalMac_27.3_26C5035r_Restore.ipsw. These third-party listings may share a source. The pinned local range receipt supplies the size of 27,206,093,542 bytes. The tool checks the extent and computes the whole transport checksum before parsing the ZIP directory. It then recreates the saved index and checks the embedded manifest. This mode has no full local specimen yet. WHOLE_ARCHIVE_MATCH, if measured, carries no Apple authorization, signing availability, supported model, successful installation or PID 1 claim. [Apple's metadata loader](https://developer.apple.com/documentation/virtualization/vzmacosrestoreimage) requires a virtualization entitlement on the entitled host application.
