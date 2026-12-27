# Customer media and the App cryptex

The 26C5035r App archive member, its signed root measurement and its original
trust cache agree. This gives us a known example of a sealed customer volume
to compare with the separately measured [recovery root](README.md). There is
no launchd or dyld on this volume. No process or guest ran during the check.

## Replay offline

Run in the WSL checkout with the existing [Image4 materials](../trust_inputs/README.md).
The media folder holds the original `141-22106-021.dmg` and four original
229-byte metadata files named by role, as listed below. None belong in Git.

```sh
export OPD_TRUST_MATERIALS=../round4/a06
export OPD_DESKTOP_MEDIA=../round4/a07
python3 -B -m root_path.media --materials "$OPD_TRUST_MATERIALS" --media "$OPD_DESKTOP_MEDIA"
python3 -B -m unittest -v root_path.test_media
```

The CLI accepts `--stock` for a relocated original BuildManifest and stock
kernelcache. The checker compares the pinned UniXNU and board sources in
the original WSL workspace. Use `--source` to point at the hash-locked
`libzbitmap.c` and `libzbitmap.h` from the existing Noble
`apfs-dkms_0.3.2-0ubuntu5_all.deb` extraction. Only the [LZBITMAP reader](https://github.com/eafer/libzbitmap)
from that source package is compiled, using Clang 22 in a private temporary
directory. No module is installed or loaded. Code signatures are verified by
the existing OpenSSL helper. The check requires no mounting, credentials,
decryption, network, raw device access or CI.

## What was measured

The comparison covers 13 signed roles for Mac17,11 and VirtualMac2,1.
Their Erase, Update and Customer identities have the same records for
these roles. Each corresponding customer ticket measurement agrees with
the selected BuildManifest digest. This does not resolve model binding or
the certificate dates discussed in [the Image4 review](../trust_inputs/README.md).

| Archive role | Member size in bytes | Root file name | Signed tags for image, root and cache | Bytes actually checked |
| --- | ---: | --- | --- | --- |
| OS | 11,408,506,880 | SystemVolume | rosi, isys, trst | root and cache |
| Cryptex1,SystemOS | 2,483,027,968 | Cryptex1,SystemVolume | csos, cssy, trcs | root and cache |
| Cryptex1,AppOS | 54,525,952 | Cryptex1,AppVolume | caos, casy, trca | image, root and cache |
| BaseSystem | 1,308,622,848 | BaseSystemVolume | bsys, csys, bstc | root and cache |

The additional OS canonical metadata role `msys` has a signed digest.
A separate [OS index comparison](CANONICAL.md) covers its 79,018,205-byte
archive member. The three AEA images remain unexamined. The report
separates the ticket-to-manifest comparison from
the CRC and SHA-384 checks over actual bytes. The original App member
required 33,111,538 compressed bytes. Only it and the four small root
objects were added to the existing private materials.

The [UniXNU profile](https://github.com/UniXNU/UniXNU/blob/0531d414fd04dcf60a3019e6e247547c8b33a326/profiles/os/macos-27.3-26C5035r/profile.toml)
declares OS as the root. SystemOS and App are optional at the profile level.
Actual desktop runtime requirements remain untested. The default UUID and
SHA-256 values agree with the saved [Iceland storage source](https://github.com/UniXNU/UniXNU-iceland/blob/ed9dc17c91cfc994d755c8bc76c2de70aed3c20d/package/IcelandSourceStorage.cpp)
and the local OPD2511 reference copy. Only App was compared directly to
actual image bytes. A matching static declaration or an IOMedia lookup
alone cannot establish [signed volume integrity](https://support.apple.com/guide/security/signed-system-volume-security-secd698747c9/web).

## App verification path

1. Verify the original customer tickets, IM4P roles, ZIP receipts and
   whole-image digest. Reject a changed image before reading APFS.
2. Follow the highest checkpoint at XID 18 and both object maps to
   AppCryptex, UUID `F2AEA010-C8EB-4AF8-92A9-4B90781CD668`. Its APFS role
   is 0. The sealed feature bit is set. Integrity metadata at XID 13
   reports an intact seal. The stored root hash matches the first
   32-byte measurement of the signed `casy` payload.
3. Verify the root and each child of the hashed filesystem tree. The
   321 nodes contain 15,274 leaf records. Resolve 2,136 file extents and
   verify all 4,824 data hashes across 13,289 logical 4 KiB blocks,
   including final padding. These checks follow the sealed volumes and
   B-tree sections of the [APFS reference](https://developer.apple.com/support/downloads/Apple-File-System-Reference.pdf).
4. Of 2,511 regular files, 377 are inline literal decmpfs type 9, 1,372
   use type 14 LZBITMAP resource forks, and 762 have plain streams.
   Compressed bytes must be expanded before comparison to logical data
   hashes. The type 14 streams decode to 19,278,125 bytes. The reader
   rejects unexpected formats. It makes no guest decoder claim.
5. Check the 30 universal executables. Their 87 primary directories have
   1,293 signed code pages, 87 detached CMS verifications and exactly 87
   distinct matches to the 87 original `trca` entries. The App checker
   also verifies all nonzero signed metadata slots, including 47 external
   Info.plist and 47 CodeResources references. No file is exported or
   executed. The recovery checker independently requires `rtsc`.

These readers support only the pinned structures. Successful replay
establishes consistency of the inspected bytes. It supplies no native
Image4 acceptance, recovery ticket, UFS readiness, or authorization.

## What the recovery traces omit

All 30 App executables use decmpfs type 14. The 391-entry stock collection
and the 18-entry recovery collection both advertise types 3, 4 and 7–12
through the Zlib personality. Only stock also advertises type 5 through
Dataless. Neither advertises 14. In [the XNU lookup](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/bsd/kern/decmpfs.c#L206-L259)
an existing registration takes precedence over a personality query.
Consequently an absent declaration leaves runtime registration unknown.

Three recovery runs captured exactly indices 0–12 at five stages each.
The checker scanned 325 pinned translation records comprising 8,889
page spans. No read covers even part of slot 14 by virtual or physical
address. The report retains a null for that observation. The type 4
restore path remains independently demonstrated.

```sh
export OPD_ROOT_PATH_CAPTURES=../build-ci/chain
python3 -B -m root_path.decoders --media "$OPD_DESKTOP_MEDIA" --chain "$OPD_ROOT_PATH_CAPTURES"
python3 -B -m unittest -v root_path.test_decoders
```

For a later independent offline observation the function `decoders.slots`
accepts the original `root.decompressors` record and an optional separate
`root.decompressor14` field from the same snapshot. Each field uses the
existing saved-translation format. The extra field must contain just
slot 14 and share the virtual page, physical page and translation path
of the prefix. There is no callback dereference or guest control. A
nonzero observation could establish slot occupancy. An actual read of a
known authenticated type 14 file would still be required to test decoding.
