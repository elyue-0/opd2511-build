"""Load the local QEMU reader without binding the conflicting entry module name.

Several historical scripts run as files with entry/ on sys.path. Their top-level
'entry' must resolve to entry.py, even after running the newer package tests.
"""
from pathlib import Path
from runpy import run_path

RSP = run_path(str(Path(__file__).resolve().parents[1]/'entry/rsp.py'), run_name=__name__)['RSP']
