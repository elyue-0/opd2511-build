# Desktop system inputs for 26C5035r

**No complete customer system or installable IPSW was found in the reviewed
workspace.** The restore APFS volume explicitly identifies its release as
`Restore`. The separate App volume and OS file measurements are useful
signed inputs to offline comparisons. Neither establishes a bootable OS.

## Local evidence

The name and size review covered the existing WSL work areas `m1-work`,
`round4`, `upstream-references`, `build-ci` and the project evidence
directory on E:. It excluded private and credential directories, source
control internals and device backups. The review did not unpack unrelated
archives. Backup copies of the same fixtures add no new system role.
The program checks the selected paths only. The JSON reports filenames,
sizes, outer types and SHA-256 for 22 inputs.

| Existing input | What the evidence supports |
| --- | --- |
| BuildManifest, four IM4M tickets, four customer trust caches, four volume root measurements | Cross-check role and digest bindings for Mac17,11 and VirtualMac2,1 with the [offline ticket reader](../trust_inputs/README.md). No OS payload or local boot policy follows from a ticket. |
| AppCryptex, 54,525,952 bytes | [Verified App volume](DESKTOP.md) with its own seal measurement. It lacks launchd and dyld. |
| OS canonical metadata, 79,018,205 bytes | [Signed file index and padded measurements](CANONICAL.md) for comparison to logical file bytes. It supplies no full OS file contents. |
| KernelCache, decompressed reference, RestoreRamDisk IM4P, restore APFS payload, RestoreTrustCache | The archive receipt binds the three original members to their manifest roles. The decompressed reference and extracted APFS are derivatives. The kernel member matches `krnl`. The distinct `rkrn` input remains unconfirmed. |
| Blank APFS, 134,217,728 bytes | Container control fixture only. |
| Stored 83-byte SystemOS prefix | ZIP header and 12 format bytes identify AEA1. This is the only outer-format observation for this member. No encrypted payload is opened. |

The archive receipt describes `UniversalMac_27.3_26C5035r_Restore.ipsw` at
27,206,093,542 bytes. The inventory records the [missing OS and SystemOS
members](CACHE_SUPPLY.md) and the separate BaseSystem member by manifest
name and declared size only. The three names end in `.dmg.aea`. An
additional name check on the stock folder uses directory metadata only.

## What can supply a supported input

Apple lists [installation options for compatible Macs](https://support.apple.com/en-us/102662).
For an Apple silicon guest, Apple's [Virtualization framework](https://developer.apple.com/documentation/virtualization/virtualize-macos-on-a-mac)
uses a complete restore image with a supported hardware configuration and
[installs the OS on a new virtual disk](https://developer.apple.com/documentation/virtualization/installing-macos-on-a-virtual-machine).
That workflow can provide a separate reference installation. The current
host's eligibility and Apple's availability of this exact seed remain
unverified. The latest available version may have different signed inputs.
An installation on another build requires its own manifest and measurements.

For a file-level comparison an authorized clear export from an existing
installation of the matching build suffices. The receiving WSL tool needs
only the selected logical files and no Apple hardware. A directory alone
cannot provide the [APFS volume group and Preboot context](https://support.apple.com/guide/security/role-of-apple-file-system-seca6147599e/web)
or demonstrate the [signed system volume seal](https://support.apple.com/guide/security/signed-system-volume-security-secd698747c9/web).
A complete boot study still needs matching SystemOS and dyld cache material,
the relevant kernel collections and boot metadata, plus a verified system
volume and its policy context. Apple documentation here addresses supported
Mac workflows only. This review establishes no Apple support or authorization
for OPD2511, redistribution or physical execution.

## Reproduction

Run from the integrated WSL checkout with the existing offline materials.
No network, firmware, disk mount, decryption, media transformation or
personalization request is used.

```sh
export OPD_TRUST_MATERIALS=../round4/a06 OPD_DESKTOP_MEDIA=../round4/a07
python3 -B -m root_path.clear_inputs --materials "$OPD_TRUST_MATERIALS" --media "$OPD_DESKTOP_MEDIA"
python3 -B -m root_path.boot_files --materials "$OPD_TRUST_MATERIALS" --media "$OPD_DESKTOP_MEDIA"
python3 -B -m unittest -v root_path.test_boot_files
```

The default boot sample is the pinned restore image. A future
`--export DIRECTORY` must name a dedicated directory of already exported
regular files, preserving the 15 relative paths listed by the default run.
The reader checks only that allowlist. It rejects symlinks, hard-linked
files, nonregular entries, size violations, changed files and AEA1 headers.
No export command or access to Data volume content is required. The
`--require-sample` option returns 2 on an incomplete or mismatched sample.

| Restore control outcome | Selected customer OS paths |
| --- | --- |
| 5 matching measurements | launchd, xpcproxy, kernelmanagerd and the kernelmanagerd and syslogd job plists |
| 5 different | SystemVersion.plist, dyld and the three kernel, platform and pthread libsystem libraries |
| 5 missing | kernel, WindowServer, loginwindow and their two launchd job plists |

The version record says macOS 27.3, build 26C5035r, yet matches zero of
three customer measurements and declares `ReleaseType=Restore`. Launchd
matches 83 of 83. Four separately queried boot cache or loader names are
absent at the exact OS index paths. This says nothing about generated
objects or Preboot contents. The consumer compares all signed segments
including auxiliary tails. The final zero padding leaves exact file sizes
unattested. Even complete sample agreement never admits a root or establishes
a guest policy decision.

The original inventory SHA-256 is
`fc9b02f57153f781c9abd152c1a3f79575107fc95a939a3a1d035925665506f7`.
The restore sample report SHA-256 is
`d46f663a47b47dc8476f223125b819ce8af6527da7c3679ee71f3b94b31e0f4b`.
