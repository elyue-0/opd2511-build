# Compare three early policy initializers in a standalone ArmVirt run

Use the independently verified standalone kernel from a clean [native link](../build_replay/enforced/README.md).
Run [artifact intake](../build_replay/intake/README.md), the local importer and the full
[three-product check](../policy_restore/final_image.py) first. The observation knows only
the selected digest and the standalone bytes. It cannot identify an Actions run by itself.

~~~sh
OPD_DEFAULTS_HISTORY=1 python3 -B -m unittest -v chain.test_boot_defaults chain.test_readback
python3 -B chain/run.py --kernel "$STANDALONE" --sha256 "$SHA256" --early-log --enforced-defaults
python3 -B chain/verify_saved.py "$CAPTURE" --kernel "$STANDALONE" --sha256 "$SHA256" --require-enforced-defaults
~~~

Set CAPTURE to the absolute test directory printed by the run. The optional environment
variable in the first command needs the archived 52076903323 standalone file. It is only
a rejection control. The test refuses the old profile before preparing the ESP.

The normal firmware chain checks the whole payload twice. This option additionally
verifies the signing policy globals by name and section in the unstripped Mach-O.
It accepts a single standalone image with no slide. Values in file-backed constant
data must match the 1, 1, 1 words in the generated guest payload.

At the first instruction of arm_init and the first instruction of arm_vm_init,
the stopped QEMU CPU exposes each 32-bit word through the virtual memory reader.
A second QMP read uses its independently computed physical load position. Both
views come from the same guest. They are compared with the original kernel bytes.
The twelve four-byte samples are retained with their digests. Each stop requires
a paused CPU before and after all three pairs of reads. The observer does not
write guest memory or run a second machine.

The offline verifier reconstructs the load with the selected kernel and checks
the EFI chain, both target PCs, both views and all three names and initial values.
It checks the exact seven-stop C sequence, EL1t, enabled MMU and caches, and stable
TCR and TTBR values at each stop. Each four-byte sample must be a regular file with
one link. A required observation missing from the report fails before any host
decoder runs.
Use the explicit verification flag when this evidence is required. A legacy
capture containing no samples can otherwise be replayed at its original scope.

An observation of early data cannot establish the later result of cs_init, the
presence or authorization of a trust cache, dynamic policy enforcement, a user-mode
transition or a physical boot. The experiment stops before those decisions.
