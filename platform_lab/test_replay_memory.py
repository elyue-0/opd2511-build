"""Offline RAMDisk rollback tests and an optional two-pass reconstruction RSS probe."""
import argparse
from contextlib import contextmanager
import io
import json
import os
from pathlib import Path
import resource
import sys
import tempfile
import unittest
from unittest.mock import patch

from chain import run
from platform_lab import ram

REPORT = "3d1bda079700e098fd9a370cb9855b2baab1b284c2f3166a85b7c422c9584578"


class ReplayVolumeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = b"\0"*32 + b"NXSB" + b"A"*(2 << 20) + b"end"
        cls.expected = run.digest(cls.data)

    def exercise(self, stream, *, expected=None, failure=None, close_error=False):
        @contextmanager
        def opened(origin):
            self.assertEqual(origin, "restore")
            yield stream, len(self.data), expected or self.expected
            if close_error:
                raise OSError("injected close error")

        initial = b"kernel and boot arguments"
        mem = bytearray(initial)
        with patch.object(ram, "_fixture", opened):
            if failure:
                with self.assertRaises(failure):
                    ram._restore_volume(mem, "restore")
                self.assertEqual(mem, initial)
            else:
                ram._restore_volume(mem, "restore")
                self.assertEqual(mem, initial+self.data)
        # No live memoryview should remain after success or a rollback.
        mem.append(1)

    def test_short_progress_does_not_skip_bytes(self):
        counts = []

        class Reader(io.BytesIO):
            def read(self, n):
                counts.append(n)
                return super().read(min(n, 65521))

        self.exercise(Reader(self.data))
        self.assertEqual(max(counts), 1 << 20)
        self.assertEqual(counts[-1], 1)

    def test_exact_length_and_digest(self):
        for data in (self.data[:-1], self.data+b"\0", self.data[:-1]+b"x", b""):
            with self.subTest(length=len(data)):
                self.exercise(io.BytesIO(data), failure=ValueError)

    def test_invalid_magic_even_when_digest_matches(self):
        wrong = self.data.replace(b"NXSB", b"----")
        self.exercise(io.BytesIO(wrong), expected=run.digest(wrong), failure=ValueError)

    def test_rollback_on_io_and_close_failures(self):
        class Fault(io.BytesIO):
            def read(self, n):
                if self.tell():
                    raise OSError("injected mid-read error")
                return super().read(n)

        self.exercise(Fault(self.data), failure=OSError)
        self.exercise(io.BytesIO(self.data), close_error=True, failure=OSError)

    def test_real_reader_and_original_source_api(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)/"fixture"
            path.write_bytes(self.data)
            path.chmod(0o400)
            with patch.dict(ram.SOURCES, {"noble": (self.expected, path)}), \
                    patch.object(ram, "SIZE", len(self.data)), \
                    patch.dict(os.environ, {"OPD_EMPTY_APFS_NOBLE": str(path)}):
                self.assertEqual(ram.source("noble"), self.data)
                mem = bytearray(b"head")
                ram._restore_volume(mem, "noble")
                self.assertEqual(mem, b"head"+self.data)
                path.chmod(0o600)
                with self.assertRaises(ValueError):
                    ram._restore_volume(mem, "noble")
                self.assertEqual(mem, b"head"+self.data)
                path.chmod(0o400)
                (Path(folder)/"alias").hardlink_to(path)
                with self.assertRaises(ValueError):
                    ram.source("noble")
                with self.assertRaises(ValueError):
                    ram._restore_volume(mem, "noble")
                self.assertEqual(mem, b"head"+self.data)


def measure(root, keep_first):
    """Read the two real inputs twice. Never start a guest or invoke the full chain verifier."""
    folder = root / "build-ci/chain/test-6_b7wuta"
    kernel = root / "m1-work/root-prelink/apfs-w08yv6tg/kernel.macho"
    volume = root / "m1-work/volume-bf50583775b5617c/volume.apfs"
    report_bytes = (folder/"result.json").read_bytes()
    run.check(run.digest(report_bytes) == REPORT, "unexpected capture")
    report = json.loads(report_bytes)

    def evidence(name):
        data = (folder/name).read_bytes()
        run.check(run.digest(data) == report["files"][name], "evidence drift")
        return data

    meta, layout = (json.loads(evidence(n)) for n in ("audit.json", "layout.json"))
    blob, tree = (evidence(n) for n in ("boot_args.bin", "qemu.adt"))
    run.check(ram.origin_for(report) == "restore" and report["guest_ram_bytes"] == 4 << 30, "wrong profile")
    readings = []

    def build(first):
        data = kernel.read_bytes()
        run.check(run.digest(data) == report["kernel_sha256"], "kernel drift")
        pa, args, buf = run.load_image(data, meta, None, False, False, dram_size=report["guest_ram_bytes"])
        if first:
            del data  # The first verifier passes temporary kernel bytes to load_image.
        ram.restore(buf, blob, tree, args, report, layout)
        buf[args-pa:args-pa+len(blob)] = blob
        buf[args+run.PAGE-pa:args+run.PAGE-pa+len(tree)] = tree
        actual = run.digest(buf)
        run.check(len(buf) == report["esp"]["payload_bytes"] and actual == report["payload_sha256"],
                  "payload mismatch")
        readings.append(dict(bytes=len(buf), sha256=actual, peak_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss))
        return buf

    with patch.dict(os.environ, {"OPD_RESTORE_APFS": str(volume)}):
        first = build(True)
        if not keep_first:
            del first
        build(False)
    return dict(scope="Linux two-pass recovery payload reconstruction only", keep_first=keep_first, passes=readings)


if __name__ == "__main__":
    if "--measure" in sys.argv:
        cli = argparse.ArgumentParser(description=__doc__)
        cli.add_argument("--measure", type=Path, required=True, help="root of the restored M3 archive")
        cli.add_argument("--keep-first", action="store_true", help="model the former lifetime for comparison")
        opts = cli.parse_args()
        if not sys.platform.startswith("linux"):
            cli.error("ru_maxrss units here require Linux")
        print(json.dumps(measure(opts.measure, opts.keep_first), indent=2))
    else:
        unittest.main()
