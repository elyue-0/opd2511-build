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
