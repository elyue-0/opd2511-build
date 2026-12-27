# Recovery fixup chains across 4 KiB boundaries

Every one of launchd's three 16 KiB chained-start pages has records in multiple 4 KiB units. The 654 [import rows](DYLD_BINDING.md) are all referenced. This matters to a future loader comparison because a reader limited to the first 4 KiB unit of each chain could miss later records. The current [strict guest](../policy_restore/MEASURED.md) stopped inside the kernel before any observed dyld execution. Its signature failure and this static file layout are separate findings.

## Reproduce in WSL

Use the original, pinned 26C5035r recovery APFS archive and the matching review-full.json receipt. No network, persistent copy of a binary, device or running guest is needed.

~~~sh
export OPD_DESKTOP_MEDIA=../round4/a07
python3 -B -Werror -m pid1_trace.dyld_pages --media "$OPD_DESKTOP_MEDIA"
python3 -B -Werror -m pid1_trace.dyld_pages --media "$OPD_DESKTOP_MEDIA" --tools
OPD_DYLD_TOOLS=1 python3 -B -Werror -m unittest -v pid1_trace.test_dyld_pages pid1_trace.test_dyld_binding pid1_trace.test_dyld_layout
~~~

The first command's sorted JSON with final LF has SHA-256 fecfc3feb5b4f0efaf05c9b40cb4cf08d435e00dc7b0b36c19f0c0054d1573a3. The second adds reference binary hashes and has SHA-256 93d0aaa672d5e081f7ff83c6083910b70a35f17561114683da85e15b90fcd010. The tests which need the real image require OPD_DESKTOP_MEDIA. The two earlier layout tests use the original APFS path directly.

## Observations

Only the first arm64e slice with subtype 0x80000002 was inspected. The 57 files include the executable and interpreter. The separate optional Combine check in the existing import-name review does not add a 58th file here. The table counts slots in file order, with no assumptions about execution order.

| Set | 16 KiB pages | Pages with records in multiple units | Occupied 4 KiB units | Cross-unit edges | Binds | Rebases |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| /sbin/launchd | 3 | 3 | 9 | 6 | 960 | 1,487 |
| /usr/lib/dyld | 5 | 4 | 13 | 8 | 0 | 2,578 |
| Required closure | 182 | 46 | 287 | 105 | 12,559 | 38,866 |

The 161 segments with starts have one active chain per declared page. All 51,425 eight-byte records individually fit in a 4 KiB unit. Each cross-unit edge reaches the next unit, with no intervening empty units in these chains. Counts reconcile because offsets strictly increase within one chain, so the number of occupied units equals the number of active chain pages plus the number of cross-unit edges.

Across 57 files, all 6,635 import rows have at least one bind slot. 293 rows are referenced more than once, including 13 in launchd. The 71 weak-import slots and 62 weak-definition lookup slots are different classifications. In launchd, 181 bind slots reference the first import row, two reference the weak import and one each refers to the strcmp and strncmp resolver rows. The Swift Builtin float library is the only file with no slots.

## Independent checks and limits

The parser follows the [published format 12 layout](https://github.com/apple-oss-distributions/dyld/blob/fd8d0c4d52320ebf64db34f3cb280310d905c5ae/include/mach-o/fixup-chains.h#L91-L174), including eight-byte stride, 24-bit import row index and eleven-bit next field. It uses the chain start as a byte offset. It checks the link-edit boundary, segment backing, page bounds, ordinal and reserved bits. It counts the auth flag without evaluating pointer authentication or interpreting rebase targets.

The optional references use [locally pinned tools](../build_host/isa_compat/TOOLS.md). LLVM 22 --chained-fixups checks page starts, geometry, import names and weak flags. This LLVM build rejects format 12 under --dyld-info. B32 cctools otool -dyld_info checks each slot's segment, declared address, original word, type and any bind name and weak flag. Input goes to LLVM on stdin and to otool through a sealed Linux memory file. An image with no entries must have only the input label in otool output. Tool output stays in memory.

The slot layout digest covers the sorted file paths followed by a zero byte and each image's binary SHA-256 digest. Each inner digest covers little-endian records in segment, page and traversal order. Each record contains an unsigned 64-bit slice-relative offset, a signed 32-bit import index or -1 for rebase and a one-byte auth flag. The [name inventory](DYLD_BINDING.md) independently fixes import row order.

The 4 KiB units are an arithmetic partition of the original aligned file segments. No guest request, selected page-in mechanism, helper call, actual bind, loader decision or runtime trust outcome follows from these measurements. No images or security checks were changed.

The [earlier two-subtype census](../source_checks/DYLD_PAGES.md) already measured forward distances in the required graph and a wider executable set. The page, crossing and location totals for this subtype agree. The additional results here link slots to import rows and independently compare each location and bind name with external tools. The wider census also covers format 1, which this reader deliberately excludes.

The [provider section review](DYLD_TARGETS.md) connects these slots to export values, re-export names, addends and resolver ranges on the same unmodified volume.
