# Recovery launchd import names

The original 26C5035r recovery files supply a static candidate for every
one of launchd's 654 chained import rows in the observed arm64e slice.
Entry to dyld is still unobserved. The two [sealed EL1 traces](TRACE_PAIR.md)
stop at the first exec denial. These results give no basis to change a trust
decision or to declare PID 1 running.

## Replay

Use the local, pinned [APFS reader and dependency receipt](../root_path/README.md).
The command reads the original recovery volume and the SHA-256-bound
`review-full.json`. It never opens the guest address space or loads a binary.
It relies on the prior signature review for the 57-file closure. It rechecks
the volume digest, snapshot, metadata, inode, original size, ownership, mode,
Mach-O identity, dependency commands and receipt fields. It rejects a missing
required file or missing signed metadata on any of these 57 paths.

```sh
python3 -B -Werror -m pid1_trace.dyld_binding --media ../round4/a07
OPD_DESKTOP_MEDIA=../round4/a07 python3 -B -Werror -m unittest -v pid1_trace.test_dyld_binding
```

The second command runs seven parser controls and three tests on the original
inputs. With the environment variable unset it skips the original-input tests.
The sorted CLI output including its final LF has SHA-256
`af74380c8d44277261ab07dcde08b9b672e3ac2198eba7b3fda4ef1ef2bbd77d`.
`row_order_sha256` binds the sorted client paths, import rows in file order,
ordinals, weak flags, hex names, addends, search classifications and results
as compact JSON lines. Names can recur and unused import entries are possible.

## First required library

`LC_LOAD_DYLINKER` names `/usr/lib/dyld`. The interpreter itself has zero
dylib dependencies and zero chained import rows. The first
`LC_LOAD_DYLIB` is `/usr/lib/libSystem.B.dylib`. Its current and compatibility
version fields agree with the client's `0x054f2803` and `0x00010000`.
The 11 library commands in launchd include nine regular and two weak loads.
The interpreter command consumes no library ordinal. All dependency names
in the 57 files are absolute, with no `LC_RPATH` or `@` expansion needed.

* Ordinal 1 accounts for 567 launchd rows, including one weak import. Only
  one row ends in libSystem itself. Following 39 re-export commands yields
  24 final providers in total. Row 0, `__NSConcreteGlobalBlock`, reaches
  `/usr/lib/system/libsystem_blocks.dylib`. Row number describes file order.
  It does not establish the first function executed or the first bind.
* The two launchd resolver entries, `_strcmp` and `_strncmp`, reach
  `libsystem_platform.dylib` through `libsystem_c.dylib`. Their selected
  implementations and the actual target of the weak import are unknown.
* libSystem re-exports `libdyld.dylib`. Its two expected file-backed sections
  `__TPRO_CONST,__dyld_apis` and `__DATA_CONST,__helper` are each eight
  bytes. The `__TEXT,__init_offsets` section in libSystem is four bytes.
  The public [dyld startup checks](https://github.com/apple-oss-distributions/dyld/blob/fd8d0c4d52320ebf64db34f3cb280310d905c5ae/dyld/dyldMain.cpp#L856-L897)
  also inspect an actual helper version. This reader measures section
  bounds only. It never follows a pointer or invokes an initializer.

## Scope and unresolved conditions

All 57 files include a macOS build command with SDK 27.3. One advertises a
15.0 minimum, the other 56 advertise 27.3 and 48 also declare Catalyst.
The report retains one current-version difference on an Objective-C import
and one extended use flag value. Compatibility fields on in-graph edges
agree. Load order, runtime platform acceptance and initialization remain
unknown.

| Chained import rows across 57 files | Count | Interpretation |
| --- | ---: | --- |
| Static names in the strong graph | 6,563 | Includes 59 resolver records, 33 weak imports and three nonzero addends. These subsets can overlap. |
| Runtime weak-definition lookup | 53 | Each has one distinct weak provider endpoint among the measured dylibs. Runtime coalescing remains open. |
| Optional external names | 19 | All are weak imports from libswiftDispatch to weak-linked Combine. Only the 19 direct export names were matched. |
| Total | 6,635 | No fixup slots, user pages, code or cache mappings were examined. |

Combine lies outside the 57-file closure. Its separate receipt lacks
`_CodeSignature/CodeResources`. Its dependencies and runtime acceptance
are unresolved. `/usr/lib/libobjc-env.dylib` is absent on the volume. No
import row in the 57 files uses that optional ordinal.

The snapshot contains nine LaunchDaemon plists and no entry named with a
`dyld_shared_cache` prefix. Other roots, Ignition and actual shared-cache
mappings remain unknown. The [embedded configuration](BOOT_CONFIG.md) has
48 boot items and nine system roots. The external launchd plist is absent.
Active configuration, boot arguments and environment are unobserved.
The [4 KiB and 16 KiB geometry observation](README.md) remains conditional.
There is no demonstrated first missing strong library here. A lawful
positive exec observation is still required before diagnosing dyld runtime
behavior.

## Format references

The disk reports dyld-27200.1. Public dyld-1378 is used as a reference for
[import ordinals](https://github.com/apple-oss-distributions/dyld/blob/fd8d0c4d52320ebf64db34f3cb280310d905c5ae/mach_o/ChainedFixups.cpp#L99-L125),
[export terminals](https://github.com/apple-oss-distributions/dyld/blob/fd8d0c4d52320ebf64db34f3cb280310d905c5ae/mach_o/ExportsTrie.cpp#L285-L334),
[two-level targets](https://github.com/apple-oss-distributions/dyld/blob/fd8d0c4d52320ebf64db34f3cb280310d905c5ae/dyld/Loader.cpp#L2853-L2864),
[explicit aliases](https://github.com/apple-oss-distributions/dyld/blob/fd8d0c4d52320ebf64db34f3cb280310d905c5ae/dyld/Loader.cpp#L3269-L3304)
and [implicit re-exports](https://github.com/apple-oss-distributions/dyld/blob/fd8d0c4d52320ebf64db34f3cb280310d905c5ae/dyld/Loader.cpp#L3438-L3451).
The reader handles only the measured formats. It skips executable and
interpreter export tries. No import in this sample requires either as a
provider. It reads all 55 in-graph dylib tries plus Combine's separate trie.
