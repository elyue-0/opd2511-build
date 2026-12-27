"""CPU-only controls and optional isolated peak-RSS comparison, no guest launch."""
import hashlib
import io
import json
from pathlib import Path
import random
import resource
import subprocess
import sys
import tempfile
import time
import unittest

from chain import esp, run


class ShortReader(io.BytesIO):
    """A binary source may make progress without filling every request."""
    def readinto(self, dest):
        return super().readinto(memoryview(dest)[:37])


class ReadbackTests(unittest.TestCase):
    def test_same_and_distinct_boundaries(self):
        n = run.READBACK_CHUNK
        data = bytearray(random.Random(2511).randbytes(2*n+19))
        for length in (0, 1, n-1, n, n+1, 2*n, len(data)):
            expected = data[:length]
            with self.subTest(length=length):
                self.assertTrue(run.payload_matches(io.BytesIO(expected), expected))
                self.assertFalse(run.payload_matches(io.BytesIO(expected+b"\0"), expected))
                if length:
                    self.assertFalse(run.payload_matches(io.BytesIO(expected[:-1]), expected))
                # No leaked memoryview may prevent a later resize.
                expected.append(0)
        for pos in (0, n-1, n, n+1, 2*n-1, 2*n, len(data)-1):
            with self.subTest(position=pos):
                changed = bytearray(data)
                changed[pos] ^= 1
                self.assertFalse(run.payload_matches(io.BytesIO(changed), data))

    def test_short_read_truncation_and_stale_tail(self):
        data = bytes(range(256))*4
        self.assertTrue(run.payload_matches(ShortReader(data), data))
        for other in (data[:-1], data+b"\0", data[:37], b""):
            self.assertFalse(run.payload_matches(ShortReader(other), data))
        chunk = b"\0"*run.READBACK_CHUNK
        self.assertFalse(run.payload_matches(io.BytesIO(chunk), chunk+b"\0"*80))

    def test_io_failure_propagates(self):
        class Fault(io.BytesIO):
            def readinto(self, dest):
                raise OSError("injected read failure")
        with self.assertRaises(OSError):
            run.payload_matches(Fault(), b"x")

    def test_only_bounded_block_requests(self):
        class Bounded(io.BytesIO):
            def readinto(self, buf):
                sizes.append(len(buf))
                return super().readinto(buf)

            def read(self, size=-1):
                eof.append(size)
                return super().read(size)

        sizes, eof = [], []
        data = b"x"*(3*run.READBACK_CHUNK+5)
        self.assertTrue(run.payload_matches(Bounded(data), data))
        self.assertEqual(sizes, [run.READBACK_CHUNK]*4)
        self.assertEqual(eof, [1])

    def test_sparse_file_sha_and_two_independent_reads(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)/"loaded"
            n = 2*run.READBACK_CHUNK+3
            sparse(path, n)
            expected = path.read_bytes()
            self.assertEqual(run.sha(path), hashlib.sha256(expected).hexdigest())
            with path.open("rb") as stream:
                self.assertTrue(run.payload_matches(stream, expected))
            with path.open("r+b") as stream:
                stream.seek(-1, 2)
                stream.write(b"\x01")
            with path.open("rb") as stream:
                self.assertFalse(run.payload_matches(stream, expected))
            self.assertNotEqual(run.sha(path), hashlib.sha256(expected).hexdigest())

    def test_empty_hash(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)/"empty"
            path.touch()
            self.assertEqual(run.sha(path), hashlib.sha256(b"").hexdigest())


def marks(size):
    return ((0, 3), (run.READBACK_CHUNK-1, 5), (run.READBACK_CHUNK, 7),
            (size//2, 11), (size-1, 13))


def sparse(path, size):
    with path.open("xb") as stream:
        stream.truncate(size)
        for pos, value in marks(size):
            stream.seek(pos)
            stream.write(bytes([value]))


def sample(mode, path):
    """Isolate only the readback and file hash, with identical resident reference bytes."""
    def peak():
        return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss

    buf = bytearray(esp.PAYLOAD)
    for pos, value in marks(len(buf)):
        buf[pos] = value
    baseline = peak()
    start = time.perf_counter()
    for _ in range(2):
        if mode == "legacy":
            ok = path.read_bytes() == buf
        else:
            with path.open("rb") as stream:
                ok = run.payload_matches(stream, buf)
        if not ok:
            raise ValueError("comparison failed")
    seconds = time.perf_counter() - start
    compared = peak()
    digest = run.digest(buf)
    if mode == "stream":
        del buf
        actual = run.sha(path)
    else:
        actual = run.digest(path.read_bytes())
    if actual != digest:
        raise ValueError("hash mismatch")
    return dict(reference_kib=baseline, compared_peak_kib=compared, peak_through_hash_kib=peak(),
                two_pass_seconds=round(seconds, 6), sha256=digest)


def benchmark():
    if not sys.platform.startswith("linux"):
        raise RuntimeError("ru_maxrss units here require Linux")
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder)/"loaded"
        sparse(path, esp.PAYLOAD)
        result = dict(bytes=esp.PAYLOAD, passes=2, chunk_bytes=run.READBACK_CHUNK)
        for mode in ("legacy", "stream"):
            output = subprocess.check_output([sys.executable, "-B", "-m", "chain.test_readback",
                                              "--sample", mode, str(path)], cwd=run.ROOT)
            result[mode] = json.loads(output)
        if result["legacy"]["sha256"] != result["stream"]["sha256"]:
            raise ValueError("different reference bytes")
        result["saved_comparison_peak_kib"] = (result["legacy"]["compared_peak_kib"] -
                                                 result["stream"]["compared_peak_kib"])
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    if sys.argv[1:] == ["--benchmark"]:
        benchmark()
    elif len(sys.argv) == 4 and sys.argv[1] == "--sample" and sys.argv[2] in ("legacy", "stream"):
        print(json.dumps(sample(sys.argv[2], Path(sys.argv[3]))))
    else:
        unittest.main()
