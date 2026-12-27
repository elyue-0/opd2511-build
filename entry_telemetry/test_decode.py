"""Synthetic wire and raster tests for the entry marker. No board or VM access."""
from contextlib import redirect_stdout, redirect_stderr
from copy import deepcopy
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
import unittest
import zlib

from entry_telemetry import decode as d


VM = 0x51234567
BOARD = 0xb1234567
TABLES = 0xc4a4d000
RGB = {"origin": (0, 128, 255), "yellow": (255, 255, 0), "orange": (255, 64, 0),
       0: (0, 0, 0), 1: (255, 255, 255)}


def encode(label=VM, *, header=0xef, tables=TABLES, hz=None, mpidr=0x80000000, trailer=3):
    """Independent bitwise CRC and wire encoder for the 24-byte payload."""
    if hz is None:
        hz = 19_200_000 if label >> 28 == 0xb else 62_500_000
    body = bytes((header,)) + mpidr.to_bytes(5, "little") + struct.pack("<IQI", hz, tables, label)
    crc = 0xffff
    for byte in body:
        crc ^= byte << 8
        for _ in range(8):
            crc = ((crc << 1) ^ (0x1021 if crc & 0x8000 else 0)) & 0xffff
    data = body + crc.to_bytes(2, "big")
    bits = "".join(f"{byte:08b}" for byte in data) + f"{trailer:04b}"
    grid = [["yellow"]*16 for _ in range(16)]
    grid[0][0] = "origin"
    for pos, bit in enumerate(bits):
        row, col = divmod(pos, 14)
        grid[row+1][col+1] = int(bit) ^ ((row+col) % 2)
    return grid


def surface(grid, layout="rgb", *, screen=False, pitch=6, dark=0):
    """Replicate each coded module and retain an arbitrary X byte."""
    width, height = (800, 600) if screen else (16*pitch, 16*pitch)
    side = 16 * pitch
    pad = bytes((width-side)//2 * len(layout))
    blank = bytes((height-side)//2 * width * len(layout))
    out = bytearray(blank)
    for row in grid:
        cells = []
        for cell in row:
            rgb = (dark,)*3 if cell == 0 else RGB[cell]
            if layout == "bgrx":
                rgb = rgb[::-1]
            cells.append((bytes(rgb) + (b"\x7d" if len(layout) == 4 else b""))*pitch)
        out.extend((pad + b"".join(cells) + pad)*pitch)
    return bytes(out) + blank


def png(rgb, width, height, extra=b""):
    def chunk(tag, data):
        return (struct.pack(">I", len(data)) + tag + data
                + struct.pack(">I", zlib.crc32(tag+data)))
    hd = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    raw = b"".join(b"\0"+rgb[n:n+width*3] for n in range(0, len(rgb), width*3))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", hd) + extra
            + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))


class Wire(unittest.TestCase):
    def test_reference_and_labels(self):
        got = d.decode_grid(encode(), VM)
        self.assertEqual(got["raw"], "ef0000008000a0acb90300d0a4c400000000674523512937")
        self.assertEqual(got["entry"], dict(tile_id=VM, daif=0x3c0, hz=62_500_000,
                                            mpidr=0x80000000, bootstrap_pagetables=TABLES))
        for label in (0, 0x50000000, 0xb0000000, 0x40000001, 0xd68e303d, -1, 1 << 32, True):
            with self.assertRaisesRegex(ValueError, "invalid entry label"):
                d.decode_grid(encode(), label)
        with self.assertRaisesRegex(ValueError, "wrong entry label"):
            d.decode_grid(encode(), VM^1)
        self.assertEqual(d.decode_grid(encode(BOARD), BOARD)["profile"], "board-candidate")
        self.assertFalse(got["boot_demonstrated"] or got["execution_independently_verified"])

    def test_guarded_fields_with_valid_crc(self):
        upper = (1 << 39) - 34*4096
        for arg, values, why in (("tables", (0, 1, 0x1001, upper+4096, 1 << 63), "x25"),
                                 ("hz", (0, 19_200_000, 1000000001), "CNTFRQ"),
                                 ("mpidr", (0, 1, 0x180000000), "MPIDR"),
                                 ("header", (0xdf, 0xcf, 0xff), "header"),
                                 ("header", range(0xe0, 0xef), "DAIF"),
                                 ("trailer", (6, 9, 15, 0), "trailer")):
            for value in values:
                with self.subTest(arg=arg, value=value), self.assertRaisesRegex(ValueError, why):
                    d.decode_grid(encode(**{arg: value}), VM)
        with self.assertRaisesRegex(ValueError, "CNTFRQ"):
            d.decode_grid(encode(BOARD, hz=62_500_000), BOARD)
        for base in (4096, upper):
            record = d.decode_grid(encode(tables=base), VM)
            self.assertEqual(record["entry"]["bootstrap_pagetables"], base)

    def test_each_damaged_module(self):
        grid = encode()
        for y, row in enumerate(grid):
            for x, cell in enumerate(row):
                bad = deepcopy(grid)
                bad[y][x] = 1-cell if type(cell) is int else "orange"
                with self.subTest(x=x, y=y), self.assertRaises(ValueError):
                    d.decode_grid(bad, VM)
        grid[1][1] = bool(grid[1][1])
        with self.assertRaisesRegex(ValueError, "binary cell"):
            d.decode_grid(grid, VM)


class Rasters(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory(dir=Path(__file__).resolve().parent)
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)

    def fixture(self, name, data):
        path = self.directory/name
        path.write_bytes(data)
        return path

    def test_exact_inputs_and_declared_raw_channels(self):
        for layout in ("bgrx", "rgbx", "rgb", "png"):
            for label in (VM, BOARD):
                data = (png(surface(encode(label)), 96, 96) if layout == "png"
                        else surface(encode(label), layout))
                path = self.fixture("tile."+layout, data)
                r = d.inspect(path, label, digest=sha256(data).hexdigest())
                self.assertEqual(r["entry"]["tile_id"], label)
                self.assertEqual(r["source"], "standalone-tile")
                self.assertTrue(r["externally_pinned"])
                with self.assertRaisesRegex(ValueError, "digest mismatch"):
                    d.inspect(path, label, digest="0"*64)
        data = surface(encode(), "bgrx")
        path = self.fixture("tile.bin", data)
        self.assertEqual(d.inspect(path, VM, layout="bgrx")["entry"]["tile_id"], VM)
        for bad in (None, "rgbx", "rgb"):
            with self.assertRaises(ValueError):
                d.inspect(path, VM, layout=bad)

    def test_full_screen_and_partial_updates(self):
        grid = encode()
        data = surface(grid, "bgrx", screen=True)
        raw = self.fixture("full.bgrx", data)
        lossless = self.fixture("full.png", png(surface(grid, screen=True), 800, 600))
        first, second = d.inspect(raw, VM), d.inspect(lossless, VM)
        self.assertEqual(first["entry"], second["entry"])
        self.assertEqual(first["source"], "armvirt-screen-layout")
        self.assertEqual(first["rectangle"], [352, 252, 96, 96])
        self.assertEqual(first["status"], "EXACT")
        with self.assertRaisesRegex(ValueError, "VM label"):
            d.inspect(raw, BOARD)
        with self.assertRaisesRegex(ValueError, "conflicts"):
            d.inspect(raw, VM, layout="rgbx")
        for pos in (0, 5, 96, 4444, 9215):
            bad = bytearray(data)
            n = ((252 + pos//96)*800 + 352 + pos%96)*4
            bad[n] ^= 1
            with self.assertRaisesRegex(ValueError, "unknown entry color|partial entry"):
                d.inspect(self.fixture("bad.bgrx", bad), VM)
        for bad in (data[:-1], data+b"0"):
            with self.assertRaisesRegex(ValueError, "raster size"):
                d.inspect(self.fixture("size.bgrx", bad), VM)

    def test_png_integrity_and_unsupported_inputs(self):
        data = png(surface(encode()), 96, 96)
        bad_crc = data[:-1] + bytes([data[-1]^1])
        for bad in (data[:-1], data+b"x", bad_crc, b"\xff\xd8\xff",
                    png(surface(encode(), pitch=7), 112, 112)):
            with self.assertRaises(ValueError):
                d.inspect(self.fixture("unusable.png", bad), VM)
        for name in ("a.jpg", "a.ppm", "unknown"):
            with self.assertRaises(ValueError):
                d.inspect(self.fixture(name, data), VM)

    def test_static_center_scope_and_calibration_refusal(self):
        quad = (0, 0, 384, 0, 384, 384, 0, 384)
        for dark, status, code in ((0, "CALIBRATED", 0), (128, "BINARY_ONLY", 3)):
            data = png(surface(encode(BOARD), pitch=24, dark=dark), 384, 384)
            digest = sha256(data).hexdigest()
            path = self.fixture("still.png", data)
            out = StringIO()
            with redirect_stdout(out):
                rc = d.main(["--camera", str(path), "--tile-id", hex(BOARD), "--sha256",
                             digest, "--quad", *map(str, quad)])
            r = json.loads(out.getvalue())
            self.assertEqual((rc, r["status"]), (code, status))
            self.assertEqual(r["source"], "static-camera-layout")
            self.assertEqual(r["entry"]["tile_id"], BOARD)
            self.assertFalse(r["execution_independently_verified"] or r["exact_rgb_observed"]
                             or r["camera_origin_verified"])
            self.assertEqual(r["measurements"]["calibrated"], code == 0)
            with self.assertRaisesRegex(ValueError, "board label"):
                d.camera(path, digest, quad, expected=VM)
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                d.camera(path, "0"*64, quad, expected=BOARD)
            with self.assertRaisesRegex(ValueError, "wrong entry label"):
                d.camera(path, digest, quad, expected=BOARD^1)
            with self.assertRaises(ValueError):
                d.inspect(path, BOARD)
            with self.assertRaises(ValueError):
                d.camera(path, digest, quad[2:]+quad[:2], expected=BOARD)
        with redirect_stderr(StringIO()), self.assertRaises(SystemExit) as err:
            d.main(["--camera", str(path), "--tile-id", hex(BOARD)])
        self.assertEqual(err.exception.code, 2)

    def test_static_partial_or_mixed(self):
        grid = encode(BOARD)
        quad = (0, 0, 384, 0, 384, 384, 0, 384)
        for point, fault in (((12,12), (255,255,0)), ((36,12), (255,64,0)),
                             ((43,12), (255,64,0)), ((67,43), (255,0,0)),
                             ((43,43), (212,)*3), ((85,85), (110,)*3)):
            def sample(x, y):
                if (x, y) == point:
                    return fault
                return RGB[grid[y//24][x//24]]
            with self.subTest(point=point), self.assertRaises(ValueError):
                d._sample(384, 384, sample, quad)


if __name__ == "__main__":
    unittest.main()
