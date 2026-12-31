import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from sbom_license_gate import audit_cyclonedx, identify_license_text, scan_directory


class LicenseGateTest(unittest.TestCase):
    def test_identify_licenses(self):
        self.assertEqual(identify_license_text("Permission is hereby granted, free of charge")[0], "MIT")
        self.assertEqual(identify_license_text("Apache License Version 2.0")[0], "Apache-2.0")
        self.assertEqual(identify_license_text("Creative Commons NonCommercial NoDerivatives")[0], "CC-BY-NC-ND-4.0")

    def test_scan_directory_override_and_denied(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "LICENSE").write_text("Permission is hereby granted, free of charge", encoding="utf-8")
            (root / "sub_mit").mkdir()
            (root / "sub_nc").mkdir()
            (root / "sub_nc" / "LICENSE").write_text("CC-BY-NC-ND-4.0 NonCommercial NoDerivatives", encoding="utf-8")
            recs = scan_directory(root, deny={"CC-BY-NC-ND-4.0"})
            by_path = {r.path: r.status for r in recs}
            self.assertEqual(by_path["."], "ok")
            self.assertEqual(by_path["sub_mit"], "inherited")
            self.assertEqual(by_path["sub_nc"], "denied")

    def test_audit_cyclonedx_sample(self):
        sbom = Path(__file__).resolve().parents[1] / "examples" / "sample-sbom.json"
        res = audit_cyclonedx(sbom, deny={"GPL-3.0", "CC-BY-NC-ND-4.0"})
        self.assertTrue(res["passed"])
        self.assertEqual(res["components_checked"], 3)


if __name__ == "__main__":
    unittest.main()
