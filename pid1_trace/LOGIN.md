# From PID 1 to a graphical login

The recovery image supplies three of nine initial file probes. It lacks both graphical job files
and both corresponding program paths. Even a successful recovery launchd would leave the system
configuration, shared cache, display and login session untested. The [local exec evidence](README.md)
still stops in policy handling before the first observed user instruction.

## Replay offline

Run from the integrated checkout with the [original customer materials](../trust_inputs/README.md),
[OS companion metadata](../root_path/CANONICAL.md), the pinned recovery image, the frozen
ArmVirt kernel collection and the two staged upstream references. No OS download, device access,
live mount, kernel modification or guest launch occurs.

```sh
export OPD_TRUST_MATERIALS=../round4/a06
export OPD_DESKTOP_MEDIA=../round4/a07
python3 -B -Werror -m pid1_trace.login --materials "$OPD_TRUST_MATERIALS" --media "$OPD_DESKTOP_MEDIA" | sha256sum
python3 -B -Werror -m unittest -v pid1_trace.test_login
```

The replay JSON has SHA-256
`f086b658a5570483831c3d4cba5f030b4f44e4988c4d42d9ee2cebefeb0dfd63`.
The two variables enable seven original-input tests in addition to four stand-alone controls.
Use `--stock`, `--image` or `--kernel` for relocated copies of the pinned inputs. The JSON
keeps mtree inode and stream identifiers as decimal strings to preserve 64-bit precision.
A successful replay confirms only the constraints on these inputs. All live service states
and OS job-to-program bindings remain unknown.

## Exact paths and gaps

The scope is a short list of observation targets. A job filename and the program listed beside
it are candidates for comparison with actual job contents. Apple's archived accounts of
[launch on demand](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html)
and [login sessions](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/Lifecycle.html)
explain the distinction between service registration, graphical login and a user's desktop.
They do not establish a fixed 26C5035r service dependency order.

| Group | Probe | OS regular paths with digest records | Recovery regular paths |
|---|---|---:|---:|
| Initial | `/sbin/launchd` and `/usr/lib/dyld` | 2 | 2 |
| Initial | xpcproxy and `/System/Library/xpc/launchd.plist` with its `.sig` | 3 | 1 |
| Initial | WindowServer job and SkyLight resource executable | 2 | 0 |
| Initial | loginwindow job and CoreServices app executable | 2 | 0 |
| Supporting | hidd, UserEventAgent-LoginWindow, clocksyncd, opendirectoryd, securityd, CoreAuthentication.daemon and security.agent.login | 14 | 0 |
| Later session | Dock, Finder, SystemUIServer and WindowManager | 8 | 0 |

The authentic OS metadata supplies path types and digest records. Neither executable modes,
accepted signatures, formal job labels, launch constraints nor actual payload bytes follow from
it. Both OS directory counts (426 LaunchDaemons and 492 LaunchAgents entries) count names.
The recovery comparison reads all nine daemon declarations and the one ReportCrash agent.
The kernelmanagerd declaration has both RunAtLoad and a hardware selector. The recovery
`FeatureFlags/Domain/WindowServer.plist` contains no job label or program.

The recovery launchd and xpcproxy satisfy 83 and 23 OS measurements respectively, each including
two alternate tail measurements. Recovery dyld matches zero of 183 comparable records. Its
2,983,104 bytes also fall outside the OS index's final size range of 4,145,153 to 4,149,248 bytes.
The version and chained fixup observations in [the recovery study](README.md#dyld-and-4-kib-vm-pages) stay scoped to
that image. Seven exact framework aliases in the OS index are links. No probed loose versioned
binary was listed. Shared cache membership and runtime resolution remain unexamined.

## A separate OPD2513 comparison

The pinned [Iceland trace](https://github.com/UniXNU/UniXNU-iceland/blob/ed9dc17c91cfc994d755c8bc76c2de70aed3c20d/evidence/full-6subsys-v15-boot.log#L349-L472)
records mount completions for the system, 26C5035r SystemCryptex, Data and AppCryptex,
then launchd PID 1, a development dyld cache and the bootstrapper greeting. Its printed
launchd UUID matches LC_UUID of the first arm64e slice on the recovery volume.
The UUID compares build identifiers only. The two environments differ in boot inputs,
board and trust context. These events are never promoted into local results.

The reader uses LF-based line numbers and intact exec records. For each selected PID it
requires one xpcproxy exec and one named exec with no intervening observed exit.
Two UserEventAgent processes have indistinguishable names, so neither is attributed to
the LoginWindow agent. Console records can interleave or be incomplete.

| Name in the [upstream log](https://github.com/UniXNU/UniXNU-iceland/blob/ed9dc17c91cfc994d755c8bc76c2de70aed3c20d/evidence/full-6subsys-v15-boot.log#L935-L1368) | PID | Proxy line | Program line |
|---|---:|---:|---:|
| opendirectoryd | 136 | 935 | 1056 |
| securityd | 142 | 941 | 1063 |
| WindowServer | 166 | 1099 | 1112 |
| loginwindow | 180 | 1160 | 1161 |
| clocksyncd | 188 | 1269 | 1272 |
| hidd | 215 | 1363 | 1368 |

The [clock source comments](https://github.com/UniXNU/UniXNU-iceland/blob/ed9dc17c91cfc994d755c8bc76c2de70aed3c20d/package/ShengEthernet.cpp#L14-L17)
suggest observing clock readiness. Here the clocksyncd exec appears after both graphical exec
lines. It would be unsafe to infer that clocksyncd must already have started for WindowServer
to execute. A [GPU submit record and return](https://github.com/UniXNU/UniXNU-iceland/blob/ed9dc17c91cfc994d755c8bc76c2de70aed3c20d/evidence/full-6subsys-v15-boot.log#L1507-L1508)
mention WindowServer PID 166. No panel scanout or authenticated user session follows from that pair.

## Remaining observations

The [reference profile](https://github.com/UniXNU/UniXNU/blob/0531d414fd04dcf60a3019e6e247547c8b33a326/profiles/os/macos-27.3-26C5035r/profile.toml#L42-L65)
has 77 kernel prelink roots. The frozen `8b7da3bc` ArmVirt collection has 12 fileset entries,
including the kernel. None have the seven selected identifiers for IOSurface, IOGraphicsFamily,
IOMobileGraphicsFamily, IOGPUFamily, IOHIDFamily, IOTimeSyncFamily and AppleCredentialManager.
These two inventories describe different kinds of membership. Neither shows a registered service.

1. Establish genuine guest trust acceptance and a live PID 1 with the corresponding dyld and cache.
2. Verify the actual launch configuration, accepted signature, job declarations, service registrations
   and observed child execs in the same boot. Confirm the installed OS, Data and cryptex mounts in use.
3. Correlate WindowServer with real [display publication and connection](https://github.com/UniXNU/UniXNU-iceland/blob/ed9dc17c91cfc994d755c8bc76c2de70aed3c20d/package/dp/NativeLegacyDisplay.cpp#L2392-L2406),
   a functioning surface, clock readiness, physical scanout and a visible login session. Check
   [digitizer association](https://github.com/qqraise/OPPO-Pad-5-Pro-macOS/blob/1c42c75a3682133055f0293b48e55ff4772922c9/board/opd2511/package/dp/NativeLegacyDisplay.cpp#L2607-L2612)
   and delivered events separately. The two source snapshots have identical display and timing files.
4. Require an authorized authentication transition and same-session evidence for the user desktop.
   Keep hardware tests behind separate authorization.
