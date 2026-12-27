# Host verification of a stage 1 observation

Use WSL from the checkout root. Keep the photograph, decoded JSON and local output outside this repository. Set OBSERVATION_JSON to the already reviewed JSON with exactly one top-level field named `pre`. Set EXPECTED_ID independently from the board build's review record.

```sh
python3 -B board/pre_sample.py --record "$OBSERVATION_JSON" --tile-id "$EXPECTED_ID" \
  --origin operator-OPD2511
```

The checker runs the pinned historical input checks in [intake](INTAKE.md). It only accepts pre-paint data. The program checks decoded metadata and does not establish photo authenticity. The default path passes only CPU node IDs, states and the observed boot CPU's timebase to SecureDT. It tests the selected CPU alone and in the historical CPU list. A host harness populates the lookup table and runs XNU's original `ml_readprop`, `ml_is_boot_cpu` and `ml_get_cpu_number` against the supplied MPIDR. This exercises property parsing and affinity lookup. It does not start CPUs, measure the counter again or run PE clock initialization.

To add a separate PE control, supply all four options below. The example's bus and CPU clocks and PSCI method are test inputs. The archived allocation belongs to a virtual machine.

```sh
python3 -B board/pre_sample.py --record "$OBSERVATION_JSON" --tile-id "$EXPECTED_ID" \
  --origin operator-OPD2511 --chain chain/test-3lps1kvb \
  --host-bus-hz 96000000 --host-cpu-hz 384000000 --host-psci smc
python3 -B -m unittest discover -s board -p test_pre_sample.py -v
```

Both control trees use the observed affinity and timer frequency. Multi-CPU cluster labels, PSCI and the timer property on secondary cores remain reference or host assumptions. The PE control never changes the physical clock or ownership fields. No ADT or image is written. The tests use synthetic metadata and the same pinned local inputs as [the existing adapter](README.md).
