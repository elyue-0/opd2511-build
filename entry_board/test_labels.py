"""Offline regressions using only the reviewed run. Mutations stay in memory."""
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from entry_board import labels


WORK = ROOT.parent / "m1-work/entry-integration/run-v8lmcOmz"
PIN = "463b7242eb109ec594b939c4d10136723fc31d138063127ab07f6fdfe4123175"
BIN = WORK / "workspace/Build/Opd2511B28/DEBUG_CLANGPDB/AARCH64"
IMAGES = {k: BIN / (k+"EntryLogger.efi") for k in ("Board", "Qemu")}
EXPECTED = {
    "Board": (0xd9f319bc, 0xb9f319bc, 0x3c24,
              "89ada3888649b63bfce6ef493c4eeaf62f0804cf188ba894dc88d0842aa1687c"),
    "Qemu": (0x47c855df, 0x57c855df, 0x3920,
             "5304753d3ae418707450585dfa8e53267f2358b1eb82560d1d7ffd6646042c9d"),
}


class Binding(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = labels.validate(WORK, PIN, IMAGES)

    def test_reviewed_pair(self):
        result = json.loads(json.dumps(self.data))
        self.assertEqual(result["source_count"], 27)
        self.assertEqual(result["input_sha256"], PIN)
        for target, expected in EXPECTED.items():
            t = result["targets"][target]
            self.assertEqual((t["panel_id"], t["log_id"], t["log_rva"], t["pe_sha256"]), expected)

    def test_pins_and_roles(self):
        with self.assertRaisesRegex(ValueError, "input.json SHA-256"):
            labels.validate(WORK, "0"*64, IMAGES)
        for roles in ({"Board": IMAGES["Board"]}, dict(IMAGES, extra=IMAGES["Board"])):
            with self.assertRaisesRegex(ValueError, "exactly Board and Qemu"):
                labels.validate(WORK, PIN, roles)
        with self.assertRaisesRegex(ValueError, "PanelLabel"):
            labels.validate(WORK, PIN, dict(Board=IMAGES["Qemu"], Qemu=IMAGES["Board"]))

    def test_strict_labels(self):
        with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
            labels._json(b'{"ids":{"board":1,"board":2}}')
        meta = labels._json((WORK / "input.json").read_bytes())
        with self.assertRaisesRegex(ValueError, "ids.json"):
            labels._ids(meta, dict(meta["ids"], virt=1))
        for board, log in [(0xd0000000, 0xb0000000), (0xd7c855df, 0xb7c855df),
                           (0xe9f319bc, 0xb9f319bc), (0xd9f319bc, 0xb9f319bd),
                           (True, 0xb0000001), (0xd9f319bc, 0xb9f319bc + 0.0)]:
            ids = dict(meta["ids"], board=board)
            logs = dict(meta["log_ids"], board=log)
            with self.subTest(board=board, log=log), self.assertRaises(ValueError):
                labels._ids(dict(ids=ids, log_ids=logs), ids)

    def test_inventory_drift(self):
        real = labels._read
        def changed(path):
            data = real(path)
            return data + b" " if path.name == "Bridge.inc" else data
        with patch.object(labels, "_read", changed), self.assertRaisesRegex(ValueError, "altered staged"):
            labels.validate(WORK, PIN, IMAGES)
        meta = labels._json((WORK / "input.json").read_bytes())
        meta["sources"]["../outside"] = meta["sources"].pop(labels.APP + "Bridge.inc")
        with self.assertRaisesRegex(ValueError, "source manifest"):
            labels._sources(WORK, meta)

    def test_embedded_words_and_instructions(self):
        for target, (panel, log, _, _) in EXPECTED.items():
            data = bytearray(IMAGES[target].read_bytes())
            row = self.data["targets"][target]
            for offset, diagnostic in (("panel_raw", "PanelLabel"), ("log_raw", "machine code")):
                for delta in ((4, 8) if offset == "panel_raw" else (4, 16, 28, 44)):
                    with self.subTest(target=target, field=offset, delta=delta):
                        where = row[offset] + delta
                        data[where] ^= 0x20
                        with self.assertRaisesRegex(ValueError, diagnostic):
                            labels._image(data, panel, log)
                        data[where] ^= 0x20
            with self.assertRaisesRegex(ValueError, "machine code"):
                labels._image(data, panel, log ^ 1)
            data[row["panel_raw"] + 12:row["panel_raw"] + 16] = b"OPDM"
            with self.assertRaisesRegex(ValueError, "duplicate panel"):
                labels._image(data, panel, log)


if __name__ == "__main__":
    unittest.main()
