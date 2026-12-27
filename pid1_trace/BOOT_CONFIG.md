# Embedded launchd declarations on 26C5035r

The recovery image lacks the external launchd plist, yet both launchd slices contain the
same XML configuration. This narrows the [login path findings](LOGIN.md). The files and
section measurements alone cannot tell which configuration the running bootstrapper would
choose or how it would merge declarations.

## Reproduce offline

Use the same private materials and environment as the [customer index replay](../root_path/CANONICAL.md).

```sh
export OPD_TRUST_MATERIALS=../round4/a06
export OPD_DESKTOP_MEDIA=../round4/a07
python3 -B -Werror -m pid1_trace.boot_config --materials "$OPD_TRUST_MATERIALS" --media "$OPD_DESKTOP_MEDIA" | sha256sum
python3 -B -Werror -m unittest -v pid1_trace.test_boot_config
```

Two independent JSON runs produced SHA-256
`a3dd7238b021f435b158863c8c6102c8f1f461c201660f70e5073def07dd8275`.
Three parser controls run without the media variables. Four additional tests replay the
original inputs. The reader consumes the unmodified recovery image, customer metadata
and a separate public OPD2513 log. It never runs a guest program or changes a boot mode.

## What is in the file

The pinned recovery `/sbin/launchd` matches all 83 digest records in the OS index.
The checker follows both fat slices, verifies the Mach-O load commands, then checks
the file ranges of `__TEXT,__config` and `__TEXT,__cstring`. The two 15,093-byte
configuration copies begin at file offsets `0x7b9fd` and `0x11a9bd`. Both lie entirely
before the ambiguous final padded block and hash to
`b41095cc0e76d7c7c5b15f8c659bae65b779d20d67d5b2a714ca363e7d497f54`.
Original code signature checks and their scope are described in the
[recovery graph review](../root_path/README.md).

Each string section includes exact names for the WindowServer and loginwindow jobs,
the xpcproxy path and the external launchd configuration path. String presence alone
does not establish an open, a registered job or a binding to a program.
The configuration contains nine system roots, five default service search paths and
seven default user search paths. Both lists include OS and App cryptex directories.
The report also preserves the distinct safe-boot lists. The `extract` function accepts
the pinned launchd bytes and returns the parsed configuration and section receipt.
Only selected declaration fields and path evidence go to the CLI output.

## Task coverage and conditions

Among 48 Boot entries, 34 specify Program, four supply a path in ProgramArguments[0]
and ten specify a Block. The external references reduce to 34 distinct absolute paths.
This set includes shutdown and conditional tasks. No execution order follows from the XML.

| Exact path result | OS metadata | Recovery volume |
|---|---:|---:|
| Regular file | 23 | 4 |
| Link at the final component | 1 | 0 |
| Opaque parent link | 3 | 3 |
| No exact entry | 7 | 27 |

The checker follows no links. Several names refer to directories on other volumes.
The recovery copies of fsck, mount and cc_fips_test satisfy the corresponding OS
measurements. The recovery tzinit matches zero of 17 comparable records and falls
outside the size range. None of these paths has been executed by the checker.

Six entries explicitly set both RequireRun and RequireSuccess. Their four distinct
program paths are indexed as regular files in the OS. The recovery volume lacks
`/usr/libexec/dirs_cleaner`, which two entries reference. One of the two,
`dirs_cleaner-usr`, explicitly specifies PerformAfterUserspaceRebootOnly.
Preserve the distinction between a missing flag and an explicit false value.
The active mode, policy decisions and resulting guest task selection are unknown.

## Compare the upstream trace

The [OPD2513 log](https://github.com/UniXNU/UniXNU-iceland/blob/ed9dc17c91cfc994d755c8bc76c2de70aed3c20d/evidence/full-6subsys-v15-boot.log#L475-L921)
contains intact announcement records for 37 distinct task names. Four of those also
have an optional-task-absent marker. One additional name has a skip record. The
checker keeps line numbers from both channels and excludes garbled lines.

For example, the [directory task records](https://github.com/UniXNU/UniXNU-iceland/blob/ed9dc17c91cfc994d755c8bc76c2de70aed3c20d/evidence/full-6subsys-v15-boot.log#L609-L640)
include an exec at line 611, a rename diagnostic at line 613 and a zero exit record
at line 616. The log does not identify the PID of the diagnostic itself. Line 640
explicitly skips the userspace-reboot-only task. Retain all four observations.
No PID 1 success, data-volume readiness or graphical login on OPD2511 is inferred.
