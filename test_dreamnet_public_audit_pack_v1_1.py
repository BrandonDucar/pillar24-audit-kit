import os
import tempfile
import unittest
from pathlib import Path

from dreamnet_public_audit_pack_v1_1 import (
    _node_hash,
    build_verified_manifest,
    emit_audit_passport,
    generate_merkle_proof,
    render_client_scorecard_md,
    run_fixed_scope_audit,
    verify_manifest_integrity,
    verify_merkle_proof,
)


class TestDreamNetPublicAuditPackV11(unittest.TestCase):
    def _create_clean_bundle(self, root: Path) -> None:
        (root / "LICENSE").write_text("MIT License\n", encoding="utf-8")
        (root / "README.md").write_text("# Clean Client Bundle\nPlain technical docs.\n", encoding="utf-8")
        (root / "src").mkdir()
        (root / "src" / "app.py").write_text("def add(x, y):\n    return x + y\n", encoding="utf-8")

    def test_01_merkle_root_and_single_leaf_proof_verify(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._create_clean_bundle(root)
            m = build_verified_manifest(root)
            self.assertEqual(m["file_count"], 3)
            leaves = [e["leaf_hash"] for e in m["entries"]]
            for idx in range(3):
                proof = generate_merkle_proof(leaves, idx)
                self.assertTrue(verify_merkle_proof(leaves[idx], proof, m["merkle_root"]))
            self.assertTrue(verify_manifest_integrity(root, m)[0])

    def test_02_one_byte_tamper_invalidates_merkle_root(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._create_clean_bundle(root)
            m = build_verified_manifest(root)
            (root / "src" / "app.py").write_text("def add(x, y):\n    return x + y + 1\n", encoding="utf-8")
            ok, reason = verify_manifest_integrity(root, m)
            self.assertFalse(ok)
            self.assertEqual(reason, "MERKLE_ROOT_MISMATCH_TAMPER_DETECTED")

    def test_03_symlink_rejected_fail_closed(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._create_clean_bundle(root)
            os.symlink(root / "LICENSE", root / "alias.txt")
            with self.assertRaises(ValueError) as ctx:
                build_verified_manifest(root)
            self.assertIn("SYMLINK_REJECTED", str(ctx.exception))

    def test_04_gate1_catches_evasive_encoded_secret_and_fails_preflight(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._create_clean_bundle(root)
            secret_tok = "%252F" + "ho" + "me%252F" + "dev/tok_" + "sk" + "-abc123"
            (root / "src" / "leak.py").write_text(f"URI = '{secret_tok}'\n", encoding="utf-8")
            audit = run_fixed_scope_audit(root)
            self.assertFalse(audit["gates"]["GATE-1_LEAK_HYGIENE"]["passed"])
            passport = emit_audit_passport(audit, "leaky-bundle")
            self.assertEqual(passport["overall_preflight_verdict"], "FAIL_PREFLIGHT")

    def test_05_gate2_catches_missing_license_all_rights_reserved_risk(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "README.md").write_text("# Unlicensed Project\n", encoding="utf-8")
            audit = run_fixed_scope_audit(root)
            self.assertFalse(audit["gates"]["GATE-2_LICENSE_COMPLIANCE"]["passed"])
            passport = emit_audit_passport(audit, "openmuse-null-license")
            self.assertEqual(passport["overall_preflight_verdict"], "PARTIAL_PREFLIGHT")

    def test_06_gate3_and_gate5_catch_internal_jargon_and_fullwidth_media(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._create_clean_bundle(root)
            (root / "README.md").write_text("Built for brandon-1 fish jury on port 8092.\n", encoding="utf-8")
            (root / "clip.\uff4d\uff50\uff14").write_bytes(b"fakevideo")
            audit = run_fixed_scope_audit(root)
            self.assertFalse(audit["gates"]["GATE-3_STRANGER_READABILITY"]["passed"])
            self.assertFalse(audit["gates"]["GATE-5_SIZE_AND_MEDIA_HYGIENE"]["passed"])

    def test_07_gate6_blocks_self_certification_and_sets_independent_authority(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._create_clean_bundle(root)
            with self.assertRaises(ValueError):
                run_fixed_scope_audit(root, force_self_certify=True)
            audit = run_fixed_scope_audit(root)
            self.assertFalse(audit["gates"]["GATE-6_NON_SELF_CERTIFICATION"]["grader_verified"])

    def test_08_clean_bundle_emits_pass_passport_and_plain_english_scorecard(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._create_clean_bundle(root)
            audit = run_fixed_scope_audit(root)
            passport = emit_audit_passport(audit, "clean-client-kit")
            self.assertEqual(passport["overall_preflight_verdict"], "PASS_PREFLIGHT")
            self.assertFalse(passport["grader_verified"])
            self.assertEqual(passport["pricing_status"], "UNPRICED_OWNER_RATIFICATION_REQUIRED")
            md = render_client_scorecard_md(passport)
            self.assertIn("PASS_PREFLIGHT", md)
            self.assertIn(passport["merkle_root"], md)

    def test_09_g0w_odd_node_duplication_matches_explicit_rfc6962_tree(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._create_clean_bundle(root)
            m = build_verified_manifest(root)
            l0, l1, l2 = [e["leaf_hash"] for e in m["entries"]]
            h01 = _node_hash(l0, l1)
            h22 = _node_hash(l2, l2)  # RFC-6962 odd-node duplication (not promotion!)
            expected_root = _node_hash(h01, h22)
            self.assertEqual(m["merkle_root"], expected_root)
            self.assertNotEqual(m["merkle_root"], _node_hash(h01, l2))
            proof_l2 = generate_merkle_proof([l0, l1, l2], 2)
            self.assertEqual(proof_l2, [{"position": "right", "hash": l2}, {"position": "left", "hash": h01}])
            self.assertTrue(verify_merkle_proof(l2, proof_l2, expected_root))


if __name__ == "__main__":
    unittest.main()
