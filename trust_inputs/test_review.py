"""Regression controls over private unmodified fixtures. All mutations stay in memory."""
from hashlib import sha256
import json
import os
from pathlib import Path
import plistlib
import unittest

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from pyasn1.codec.der.encoder import encode

from . import image4 as im, materials as src, review as r, runtime as rt


class TrustInputs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = Path(os.environ.get("OPD_TRUST_MATERIALS", r.pid1.ROOT.parent/"round4/a06"))
        cls.chain = Path(os.environ.get("OPD_TRUST_CHAIN", r.pid1.ROOT/"chain"))
        cls.stock = r.pid1.inputs.APPLE
        cls.restore = r.pid1.inputs.LAB/"restore-inputs-jMztvhRm"/Path(r.inventory.COMPANION).name
        cls.code = r.pid1.inputs.LAB/"restore-code-I0AZih3n.json"
        cls.roots = src.anchors(cls.stock)
        cls.tickets = {n: im.der(src.read(cls.data/n, 10000, src.MEMBERS[n]["sha256"])) for n in src.LEAVES}
        cls.doc = plistlib.loads(src.read(cls.stock/"BuildManifest.plist", 48 << 20, r.pid1.MANIFEST))
        cls.static = src.read(cls.data/"StaticTrustCache", 1 << 20, src.MEMBERS["StaticTrustCache"]["sha256"])

    def test_evidence_only(self):
        result = r.review(self.data, self.stock, self.code, self.restore, self.chain)
        self.assertEqual(result["archive"]["inspected_bytes"], 497376)
        self.assertEqual(result["physical_handoff"], "HOLD")
        for flag in ("execution_authorized", "boot_demonstrated", "guest_cache_load_observed",
                     "recovery_ticket_verified", "guest_kernel_binding_verified", "full_ipsw_verified", "trusted_timestamp_verified"):
            self.assertIs(result[flag], False)
        for model, count in zip(src.MODELS, (41, 12)):
            outcome = result["identities"][model.product]
            self.assertEqual(outcome["erase_identity"], model.erase)
            self.assertIs(outcome["stock_im4p_matches_customer_krnl_digest"], model.prefix == "")
            tickets = outcome["global_tickets"]
            self.assertEqual(len(tickets["macOS"]["signed_objects"]), count)
            self.assertEqual(len(tickets["cryptex1"]["signed_objects"]), 9)
            for t in tickets.values():
                self.assertIs(t["platform_policy_verified"], False)
                self.assertIs(t["personalization_verified"], False)
                self.assertTrue(set(r.RESTORE.values()).isdisjoint(t["signed_objects"]))
            for date_field in ("root_dates", "leaf_dates"):
                self.assertIs(tickets["macOS"][date_field]["within_interval_at_tstp"], False)
                self.assertIsNone(tickets["cryptex1"][date_field]["within_interval_at_tstp"])
            for role in ("RestoreTrustCache", "RestoreRamDisk"):
                record = outcome["recovery_roles"][role]
                self.assertIs(record["erase_personalize"], True)
                self.assertIs(record["same_digest_as_mac17_erase_manifest"], True)
                self.assertIs(record["update_matches_mac17_erase_manifest"], False)
        counts = {role: sum(map(len, row["recovery_code_rows"].values()))
                  for role, row in result["customer_cache_inputs"].items()}
        self.assertEqual(counts, {"StaticTrustCache": 4, "Ap,BaseSystemTrustCache": 2,
                                  "Cryptex1,AppTrustCache": 0, "Cryptex1,SystemTrustCache": 0})
        for name, length in (("native19", 22592), ("scaled24", 22593)):
            guest = result["saved_guests"][name]
            self.assertEqual(guest["continuous_log_bytes"], length)
            self.assertEqual(guest["adt_memory_map"], ["RAMDisk"])
            self.assertEqual((guest["pid1_errors"], guest["terminal_el"]), (2, 1))

    def test_signature_negative(self):
        for name, m in self.tickets.items():
            family = "macOS" if "macOS" in name else "cryptex1"
            data, leaf, sig = encode(m[2]), encode(m[4][0]), bytes(m[3])
            args = (self.roots[family], name, family)
            for body, signature in ((data[1:], sig), (data, sig[:-1])):
                with self.subTest(ticket=name, length=len(body)), self.assertRaises(InvalidSignature):
                    im.signatures(body, leaf, signature, *args)

    def test_issuer_and_certificate_pins(self):
        m = self.tickets["macOS.im4m"]
        for root, leaf in (("cryptex1", "macOS.im4m"), ("macOS", "vm-macOS.im4m")):
            with self.subTest(root=root, leaf=leaf), self.assertRaisesRegex(ValueError, "certificate pin"):
                im.signatures(encode(m[2]), encode(self.tickets[leaf][4][0]), bytes(m[3]),
                              self.roots[root], "macOS.im4m", "macOS")

    def test_cross_model_denied(self):
        for model, other in (src.MODELS, src.MODELS[::-1]):
            for family in src.ROOTS:
                m = self.tickets[model.prefix+family+".im4m"]
                leaf = x509.load_der_x509_certificate(encode(m[4][0]))
                with self.subTest(model=model.product, family=family), self.assertRaisesRegex(ValueError, "model mismatch"):
                    im.evaluate_objects(leaf, m[2], self.doc["BuildIdentities"][other.customer], family)

    def test_certificate_constraints(self):
        m = self.tickets["vm-macOS.im4m"]
        leaf = x509.load_der_x509_certificate(encode(m[4][0]))
        role = im.fields(im.der(leaf.extensions.get_extension_for_oid(im.ROLE_OID).value.value))
        manp = im.fields(im.fields(im.fields(m[2])["MANB"])["MANP"])
        for key, wrong, reason in (("BORD", None, "missing required"), ("ECID", manp["BORD"], "forbidden"),
                                   ("CHIP", manp["SDOM"], "constraint mismatch")):
            altered = manp.copy()
            if wrong is None:
                del altered[key]
            else:
                altered[key] = wrong
            with self.subTest(field=key), self.assertRaisesRegex(ValueError, reason):
                im.enforce(im.fields(role["MANP"]), altered)
        with self.assertRaisesRegex(ValueError, "missing required property DGST"):
            im.enforce(im.fields(role["OBJP"]), {})

    def test_archive_swap_truncation_and_trailing_data(self):
        for name, m in self.tickets.items():
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "member drift"):
                src.member(encode(m)[:-1], name)
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "trailing DER"):
                im.der(encode(m)+bytes(1))
        with self.assertRaisesRegex(ValueError, "member drift"):
            r.cache_entries(self.static, role="Ap,BaseSystemTrustCache")
        with self.assertRaisesRegex(ValueError, "member drift"):
            r.cache_entries(src.read(self.restore, 23323, r.inventory.COMPANION_SHA))

    def test_plain_module_identity(self):
        payload = bytes(im.der(self.static)[3])
        report = r.compare_static_module(payload, self.static)
        self.assertTrue(report["byte_identity"])
        self.assertFalse(report["execution_authorized"])
        self.assertEqual(report["module_sha256"], sha256(payload).hexdigest())
        for wrong in (self.static, payload[:-1], payload[1:]+payload[:1]):
            with self.subTest(size=len(wrong)), self.assertRaisesRegex(ValueError, "unconfirmed plain"):
                r.compare_static_module(wrong, self.static)

    def test_fresh_evidence_and_overlap(self):
        subdir, digest, _ = r.pid1.ORIGINALS["native19"]
        folder = self.chain/subdir
        result = json.loads(src.read(folder/"result.json", 1 << 20, digest))

        def raw(name):
            return src.read(folder/name, 8 << 20, result["files"][name])

        symbols = json.loads(raw("symbols.json"))
        before = rt.early(raw, "_trust_cache_runtime_init", symbols)
        after = rt.early(raw, "_IOKitBSDInit", symbols)
        _, first = r.pid1.snapshot("init_path_ret", raw, symbols)
        _, last = r.pid1.snapshot("_panic", raw, symbols)
        with self.assertRaisesRegex(ValueError, "fresh empty-segment"):
            rt.transition(before, after.replace(rt.EMPTY, b""), first, last)
        with self.assertRaisesRegex(ValueError, "early to exec overlap"):
            rt.transition(before, after, (first[0]+1, first[1]), last)
        with self.assertRaisesRegex(ValueError, "exec to panic overlap"):
            rt.transition(before, after, first, (last[0]-1, last[1]))


if __name__ == "__main__":
    unittest.main()
