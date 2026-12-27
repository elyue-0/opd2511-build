# PID 1 exec input on the sealed ArmVirt fallback

The pinned kernel supplies a null `envp` input to the exec argument block
on this call path. X3 was nonzero at both `init_fallback` entries. Reading
X3 as an environment pointer would give the wrong interpretation.

Run from the original lab with the two [sealed captures](TRACE_PAIR.md) and
the verified local kernel. Either full command replays both traces. Use
the first for a report or the second for regression coverage.

```sh
python3 -B -Werror -m pid1_trace.exec_environment
OPD_PID1_PAIR=1 python3 -B -Werror -m unittest -v pid1_trace.test_exec_environment
```

The sorted report including its final LF has SHA-256
`8d615c35a5a11c8213a657375a82c185200ada02aa77ce4eb80bee92595cc963`.
Without the environment variable the tests check instruction omissions and
an unreviewed code prefix only.

## Evidence boundaries

* Both captures agree across the recorded HMP and RSP registers at the
  `/sbin/launchd` fallback. The EL1 path and return site tie the stop to
  `_load_init_program+0x1a0`. No guest argument address is followed.
* In the pinned fileset, `_load_init_program_at_path+0x114` writes the
  first two fields at SP+56. The next instruction stores two zero words
  of eight bytes each at SP+72. X1 points to SP+56 at the call to
  `___mac_execve`. The `envp` slot at offset 16 therefore receives zero.
  The callee preserves X1 in X23 and copies the field to offset 16 of
  `image_params`. The checker verifies the compiled function prefixes and
  direct branch targets. [Apple's init argument construction](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/bsd/kern/kern_exec.c#L7944-L8026)
  and [exec argument copy](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/bsd/kern/kern_exec.c#L6048-L6064)
  identify the fields. Local source variants can add a fourth parameter.
  This result applies only to the measured build and call path.
* The process pointer at fallback entry differs from the saved process
  pointer at panic in both runs. The XNU exec path includes [a new process
  and task followed by a switch](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/bsd/kern/kern_exec.c#L6086-L6149).
  The existing identity checks use the same `image_params` at the two MAC
  calls and panic. They require no process pointer equality across exec.
* The actual exec argument block was never sampled. Arguments, environment
  and Apple-vector counts are unknown. XNU builds the [Apple vector
  separately](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/bsd/kern/kern_exec.c#L7055-L7080).
  No process contents or user pages were read. No dyld execution, cache
  mapping or environment delivery can be inferred from a null input field.
