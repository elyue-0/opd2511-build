# Which 26C5035r bytes the desktop path still needs

The next distinct input for the shared-cache question is a verified
**SystemOS** volume for this build and product family. The inspected
customer OS index and App files contain zero `dyld_shared_cache_` names.
They leave the contents of the mounted SystemOS cryptex unknown.
The [upstream OPD2513 run](https://github.com/UniXNU/UniXNU-iceland/blob/ed9dc17c91cfc994d755c8bc76c2de70aed3c20d/evidence/full-6subsys-v15-boot.log#L405-L464)
mounted SystemOS before reporting a development cache. That observation
does not identify all subcache files or establish execution on OPD2511.

## Reproduce

Use the original private [customer material](DESKTOP.md), the saved
[OS comparison](CANONICAL.md) and the [launchd configuration reader](../pid1_trace/BOOT_CONFIG.md).
The additional `dyld-1378` directory holds the three original open-source
files linked below by basename. No compiler or code from that directory
is run. The existing pinned App decoder runs in user space.

```sh
export OPD_TRUST_MATERIALS=../round4/a06
export OPD_DESKTOP_MEDIA=../round4/a07
python3 -B -m root_path.cache_supply --materials "$OPD_TRUST_MATERIALS" --media "$OPD_DESKTOP_MEDIA"
python3 -B -m unittest -v root_path.test_cache_supply
```

The original report SHA-256 is
`d98df182eaab6235b6d54be24c1c1c8bedcf9742743f75382b4315cc615dacdb`.
The tests isolate the two missing original images in an empty temporary
folder so later acquisitions cannot change the regression result.
For normal operation `--cache` defaults to the existing stock IPSW folder.
The reader probes only the two selected archive names and `OS.raw.dmg` and
`SystemOS.raw.dmg`. Missing is recorded. Unexpected size or digest is an
error. Archive comparisons stream ZIP size, CRC and declared SHA-384.
A raw image uses the independent UniXNU SHA-256 and APFS block geometry.
These checks give file identities only. There is no network, extraction,
decryption, mounting, cache generation, trust-policy change or boot.

## Sources and paths

1. The Apple [cache format header](https://github.com/apple-oss-distributions/dyld/blob/fd8d0c4d52320ebf64db34f3cb280310d905c5ae/include/mach-o/dyld_cache_format.h#L628-L654)
   declares the macOS directory, cache-name base and three cryptex prefixes.
   Both signed recovery dyld slices contain those five literal strings.
   The recovery dyld bytes differ from the OS measurements. The public
   1378 source describes a reference implementation only.
2. The [process configuration](https://github.com/apple-oss-distributions/dyld/blob/fd8d0c4d52320ebf64db34f3cb280310d905c5ae/dyld/DyldProcessConfig.cpp#L1094-L1270)
   can receive a directory descriptor through ignition or use the system
   directory. The [runtime](https://github.com/apple-oss-distributions/dyld/blob/fd8d0c4d52320ebf64db34f3cb280310d905c5ae/dyld/SharedCacheRuntime.cpp#L399-L471)
   looks up the selected architecture and reads suffixes from a
   compatible cache header. A log marker or the word development alone
   cannot establish filenames or membership.
3. The checked [XNU macOS path table](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/bsd/vm/vm_unix.c#L762-L779)
   gives three candidate directories. The base path joins
   `/System/Library/dyld/` with `dyld_shared_cache_arm64e`. The other two
   candidates prepend `/System/Volumes/Preboot/Cryptexes/OS` and
   `/System/Cryptexes/OS`. The OS index contains a Preboot directory and
   opaque links at `/System/Cryptexes/OS` and `/System/Cryptexes/App`.
   This check never follows a link or assumes a particular runtime
   search order, mount layout or policy decision.

## App evidence after bootstrap

The embedded launchd system roots and both default and safe-boot lists
name App and OS directories. Ten App LaunchAgent plists refer to ten
different signed App programs with 23 unique MachService declarations.
Nine provide Program and one uses ProgramArguments[0]. No App LaunchDaemon
plist was found. The declarations show how to find candidates. They do
not show whether launchd loaded them.

The check reads all 60 ARM slices of the 30 measured App files. Each
pair agrees on the direct imports and staging declarations. Counts below
use one copy per file. A reference is required if any selected file gives
it a non-weak edge. This records static imports only.

| Selection | Distinct required | OS regular file | Opaque link ancestor | No exact OS entry | Weak only |
| --- | ---: | ---: | ---: | ---: | ---: |
| Ten LaunchAgent programs | 40 | 1 | 10 | 29 | 22 |
| All App Mach-O files | 59 | 1 | 14 | 44 | 23 |

The only regular OS file in both sets is dyld. The App image supplies no
exact loose-file match to its own imports. Among the 408 load commands,
28 select dyld, 240 load libraries and 140 are weak. For instance, the
Safari executable needs dyld, the Safari framework and libSystem.
The OS index has an opaque link at the Safari framework directory.
Twenty-six App files include a staged search declaration, yet no regular
App file sits under its named Safari staging directory. This gives no
proof that a guest would apply the declaration. Shared-cache membership,
dynamic loads, symbol resolution and actual WindowServer imports remain
unmeasured.

## Cost and identity

| Selected role | Original member | ZIP payload bytes | OPD2513 raw APFS reference bytes |
| --- | --- | ---: | ---: |
| OS | 141-22233-021.dmg.aea | 11,408,506,880 | 14,493,417,472 |
| SystemOS | 141-22145-021.dmg.aea | 2,483,027,968 | 2,917,138,432 |
| Total | | 13,891,534,848 | 17,410,555,904 |

The pinned central index lists the SystemOS root and trust-cache
companions. It lists no SystemOS mtree or separate dyld cache member.
The smaller `141-86765-008.dmg.aea` belongs to nine identities for
Mac18,1, Mac18,2 and Mac18,5. The other 189 identities, including
Mac17,11 and VirtualMac2,1, select the SystemOS member in the table.
The reader checks each selected role against both original signed
customer identities. It retains the [trust review's limitations](../trust_inputs/README.md).

The second size column uses 4 KiB block counts from the
[OPD2513 APFS log](https://github.com/UniXNU/UniXNU-iceland/blob/ed9dc17c91cfc994d755c8bc76c2de70aed3c20d/evidence/full-6subsys-v15-boot.log#L336-L446),
joined to the profile UUID and the printed window length. App provides a
known local control of 54,525,952 bytes. These figures exclude HTTP and
ZIP overhead, working space, Data and other volumes. They do not
authorize a download, supply content keys, or predict board capacity.
