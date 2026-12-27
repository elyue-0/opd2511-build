#!/usr/bin/env bash
# Host-only groups run independently, including after a failed check.
set -eu -o pipefail
cd "$(dirname "$0")/.."
if (( $# > 1 )) || [[ $# == 1 && $1 != --workspace ]]; then
    echo 'usage: bash build_replay/quick.sh [--workspace]' >&2
    exit 2
fi
status=0
run_group() {
    local name=$1
    shift
    echo "== $name"
    if ! "$@"; then
        echo "FAILED $name" >&2
        status=1
    fi
}
m1_tests() {
    (cd m1 && python3 -B -m unittest -v)
}
run_group m1 m1_tests
run_group build python3 -B -m unittest -v build_replay.test_catalog build_replay.test_object_cache build_replay.test_doconf build_replay.test_receipts build_replay.test_runner
run_group optical python3 -B -m unittest -v entry_telemetry.test_decode entry_telemetry.test_pair
if [[ $# == 1 ]]; then
    run_group links python3 -B -m build_replay.catalog
    run_group entry python3 -B -m unittest -v entry_board.test_labels
    run_group recovery python3 -B -m unittest -v offline.root_contract.test_pid1 offline.root_contract.test_inventory
    if [[ -f pid1_trace/historical.py ]]; then
        run_group pid1_history python3 -B -m pid1_trace.historical
        run_group pid1_reason python3 -B -m pid1_trace.test_reason
    else
        echo 'SKIP pid1_trace is absent from this revision'
    fi
fi
exit "$status"
