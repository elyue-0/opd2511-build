# 26C5035r installation identities

No additional clear system or recovery volume was identified in this review.
The prior [media inventory](ROOT_INPUTS.md) is still the source of measured
bytes. This check adds an exhaustive comparison across the 198 BuildManifest
identities and the 1,801 entries of the saved ZIP directory. It joins nine
disk members to 18 companion objects. Their 27 manifest digests are distinct.

Each of 66 products has an Erase install, Update install and macOS Customer
identity. Within a product the OS, BaseSystem and cryptex payloads and their
companions stay the same across all three variants. The install variants
have different recovery members.

| Install identity | RestoreRamDisk | Archive member bytes | RestoreTrustCache bytes | Prior measured copies |
| --- | --- | ---: | ---: | --- |
| Customer Erase Install | 141-22079-021.dmg | 385,875,995 | 23,323 | Both |
| Customer Upgrade Install | 141-22092-021.dmg | 392,167,451 | 23,543 | Neither |
| macOS Customer | absent | — | — | Neither role declared |

The macOS Customer identity also uses RestoreBehavior Erase. It omits
RestoreKernelCache. In the two install variants all 14 kernel member names
carry different measurements for KernelCache and RestoreKernelCache. Both
the role and the digest matter. This comparison extends the two-model
[customer ticket review](../trust_inputs/README.md) only at the level of
manifest declarations. It authenticates no additional ticket.

The other two plain `.dmg` names are AppOS and RosettaOS. The App image
has a verified APFS catalog but lacks launchd and dyld. The separate
7,883,194,368-byte `141-22247-021.dmg` is declared as Cryptex1,RosettaOS.
No payload or filesystem inspection is available for RosettaOS or Update.
A filename alone establishes no plaintext format. The five `.dmg.aea`
names cover OS, BaseSystem, two SystemOS variants and ExclaveOS. Only
their directory entries, manifest records and existing companion receipts
are considered.

The [APFS receipt](APFS_ROLES.md) records 1,388 files and 818 directories
on the 385,875,968-byte extracted Restore disk. AppCryptex has 2,511 files
and 589 directories on 54,525,952 bytes. Both have role zero. The report
includes the observed logical lengths and absence of the 15 selected boot
paths. Five paths match customer index measurements, five differ and five
are absent. Customer file lengths remain unverified. Preboot, Data and
Update directory names alone do not establish mounted volumes.

## Replay

```sh
export OPD_DESKTOP_MEDIA=../round4/a07 OPD_TRUST_MATERIALS=../round4/a06
python3 -B -m root_path.identity_roles --media "$OPD_DESKTOP_MEDIA" --materials "$OPD_TRUST_MATERIALS"
python3 -B -m unittest -v root_path.test_identity_roles
```

The report SHA-256 is
`018caee180c96b8971fa550cc33351d1c0a6e44df81d2d499f744027c2141519`.
Replay opens pinned metadata only. It checks directory entries under the
stock, media, recovery receipt and recovery component directories for
newly named Update and RosettaOS candidates. A separate workspace review
found no matching names or sizes in the WSL work, round4, upstream or
integrated project trees. Private locations and unrelated archives were
excluded. An unrecognized copy elsewhere remains possible.
