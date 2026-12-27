# Recovery bind targets in provider sections

All 654 launchd import rows have a static candidate in the required arm64e image graph. Of these, 575 refer to instruction sections, 72 to file-backed data and seven to zero-fill sections. Two refer to resolver stubs. This is a host observation on 26C5035r. The [strict recovery trace](../policy_restore/MEASURED.md) still ends at the earlier signature rejection in EL1.

[dyld_targets.py](dyld_targets.py) checks the original APFS volume, the previous [name and dependency receipts](DYLD_BINDING.md) and the [slot inventory](DYLD_PAGES.md). Its input and code checks retain the same scope. There is no guest address space, base slide, pointer signing, runtime binding, initialization or resolver execution here.

## Coverage

| Static classification | Import rows | Bind slots |
| --- | ---: | ---: |
| Ordinary ordinal or self within the graph | 6,563 | 12,478 |
| Weak-definition lookup with one candidate endpoint | 53 | 62 |
| Weak external Combine reference, outside the range check | 19 | 19 |
| Total | 6,635 | 12,559 |

The first two classes have 2,908 distinct tuples of provider, export value, optional resolver and addend, across 48 providers. There are 5,559 rows in instruction sections, 941 in file-backed data and 116 in zero fill. All three nonzero import-table addends are +16 in libc++ references to libc++abi. Their 90, 22 and 38 slots remain in the original __AUTH_CONST,__const sections after adjustment. The check does not establish object extents inside a section. No unauthenticated bind slot has an additional nonzero inline addend.

Of the 6,563 in-graph rows, 298 follow an explicit re-export and 279 use a different terminal name. The traversal checks each provider and alias against its load ordinal. The 59 resolver rows reference five distinct stub and resolver pairs. The two values must separately land on complete, aligned instructions. The checker follows the [Apple export terminal distinctions](https://github.com/apple-oss-distributions/dyld/blob/fd8d0c4d52320ebf64db34f3cb280310d905c5ae/mach_o/ExportsTrie.cpp#L282-L320) and [Mach-O section flags](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/EXTERNAL_HEADERS/mach-o/loader.h#L475-L565). Absolute or function variant exports cannot qualify as ordinary target candidates.

The optional LLVM 22 check compares the names, values and flag annotations of all 30,405 direct exports in all 55 required dylibs, including six absolute values and six resolver pairs. It also checks the total record count. Re-export routes are checked by the local parser. The 19 external rows receive no section credit. No evidence here determines whether the weak candidates would win, whether any resolver returns the right implementation, or whether codesigning policy allows the process to run.

## Reproduce in WSL

~~~sh
export OPD_DESKTOP_MEDIA=../round4/a07
python3 -B -Werror -m pid1_trace.dyld_targets --media "$OPD_DESKTOP_MEDIA" --tools
OPD_DYLD_TOOLS=1 python3 -B -Werror -m unittest -v \
  pid1_trace.test_dyld_targets pid1_trace.test_dyld_pages pid1_trace.test_dyld_binding
~~~

The report with LLVM has SHA-256 19cd2e227c780ce464b1f204393738935e44e59c6c8c4edacc8a40ea5ba7ca6f. Without --tools the report has SHA-256 0881fc5ebf3eb7108e31452e319080b9e3bcdc91eb5e4d367492719b0d1fb5cf. Only the reference counts differ. Both outputs include the final LF.
