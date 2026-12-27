# Recorded PID 1 messages across three APFS boots

Both strict archives end their message histories on the launchd signature
load error. The ordinary archive then reports a dyld signature check and
rejection. These are messages about attempted validation. No record here
proves that dyld ran in user mode.

~~~sh
export OPD_SOURCE_CHAIN=../build-ci/chain
python3 -B -m source_checks.recovery_log
python3 -B -m unittest -v source_checks.test_recovery_log
~~~

The two strict runs share a kernel digest. All three archives share
the recovery image and boot_args hashes and the 19.2 MHz timebase.
The checker reads existing observations only. Its JSON output omits
raw messages, addresses and individual arguments.

## Evidence strength

| Archive | Observer | Snapshots | Writer | Lines | Timed lines | Recovered prefix |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| vh31_rc_ | strict, failed | 124 | 21702 | 280 | 275 | 5318 |
| nmw420yp | strict, completed | 133 | 21697 | 280 | 275 | 5313 |
| ljj0hj6t | ordinary, completed | 130 | 22593 | 292 | 284 | 6209 |

The reader stays at zero and no wrap is observed in the static 128 KiB
message ring. Per-stop files contain at most 16384 bytes. Overlapping
snapshots match through the final cursor. All three have 22 saved early
Kdebug events and no recorded early overflow.

The first strict observer retains HOLD and its failure reason
`PID 1 panic: unexpected panic site`. Its root-stages list ends at
tc_mac_00_ret. The additional panic snapshot has a saved EL1 PC matching
the panic symbol, a ring header digest, scalar reads and a final tail.
There is no corresponding translations file or successful result manifest.
The independent fingerprint of 507 files was calculated after collection.
It permits drift detection and cannot certify the original observation.
The complete strict archive independently has a translated panic entry.
Its last six recorded stops, from tc_parse_ret to panic, retain exactly
the same writer. No data were substituted between the two recordings.

## First differences and last common message

* Line numbers include blank lines and unprefixed continuations.
  Removing only timestamp prefixes leaves the first ordinary versus
  strict difference on line 11, the build banner. The last difference
  within the common 280-line interval is on line 225.
* Removing the build date and grouping numbers and addresses gives the
  first ordering difference on line 18. The three runs list different
  VM regions first. There are 26 different positions versus ordinary,
  with matching multiplicities. Between the two strict runs, only
  positions 18–30 differ at this level. Number grouping loses values,
  so the checker separately requires the literal launchd failure lines.
* The 55 message bodies at lines 226–280 match byte for byte after
  removing timestamp prefixes alone. The launch attempt is on line 269.
  The first common return observation ends at 277. The next 197 bytes
  in each run include the PID 1 signature error and load error 4 for
  launchd at 280.
* Only the ordinary recording continues with another 12 lines.
  Line 281 is its first dyld rejection message. Both strict records
  have no subsequent message timestamps. Their later observation
  duration is unknown. These logs alone do not locate a causal kernel
  branch or establish the reason for the final panic.

The [integer clock model](STANDALONE_LOG.md) gives elapsed bounds
in ticks instead of comparing timestamps between independent boots.
From line 269 to 280, vh31_rc_ takes 848370–848406 ticks, nmw420yp
takes 854165–854201 ticks and ljj0hj6t takes 848408–848444 ticks.
The next ordinary message arrives another 199748–199784 ticks later,
about 10.4 ms. The ranges describe the displayed message times and
do not measure execution time of a single function.
