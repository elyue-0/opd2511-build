#!/usr/bin/env bash
# Saved traces, native host unit tests and a historical board review only.
set -euo pipefail
umask 077
panel=$(realpath "${1:?panel run directory}")
obs=$(realpath "${2:?ArmVirt observation pair}")
cd "$(dirname "$0")/.."
python3 -B physical/panel.py "$panel" --replay
python3 -B physical/test_pixels.py "$panel"
python3 -B -m telemetry.test_optical "$panel"
python3 -B observation/verify.py "$obs"
python3 -B observation/test_saved.py "$obs"
python3 -B -m unittest discover -s board
python3 -B board/intake.py
echo 'Offline evidence consistent. Physical EBS, live ownership and XNU boot remain unverified.'
