import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import build_discovery_payloads as bdp
import verify_finding as vf


class AdversarialPocVerifierTests(unittest.TestCase):
    def test_classification_gate_blocks_internal_for_cloud(self):
        with self.assertRaises(SystemExit):
            vf.check_data_classification({"classification": "internal"}, is_local_offline=False)
        vf.check_data_classification({"classification": "internal"}, is_local_offline=True)
        vf.check_data_classification({"classification": "public"}, is_local_offline=False)

    def test_query_endpoint_rejects_non_loopback(self):
        with self.assertRaises(ValueError):
            vf.query_endpoint("https://tunnel.ngrok.io/v1/chat/completions", "m", {}, "pass", 5)

    def test_discovery_payloads_rejects_traversal_symlinks_and_bad_overlap(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            src = ws / "src"
            src.mkdir()
            outside = ws / "secret.txt"
            outside.write_text("SECRET\n")
            (src / "app.py").write_text("def ok():\n    return 1\n")
            (src / "link.py").symlink_to(outside)
            out = ws / "out"

            # Path traversal rejected
            self.assertEqual(
                bdp.main([
                    "--source-root", str(src), "--files", "../secret.txt",
                    "--classification", "public", "--model", "m", "--out-dir", str(out),
                ]),
                2,
            )
            # Symlink rejected
            self.assertEqual(
                bdp.main([
                    "--source-root", str(src), "--files", "link.py",
                    "--classification", "public", "--model", "m", "--out-dir", str(out),
                ]),
                2,
            )
            # Overlap >= chunk_lines rejected
            self.assertEqual(
                bdp.main([
                    "--source-root", str(src), "--files", "app.py",
                    "--classification", "public", "--model", "m", "--out-dir", str(out),
                    "--chunk-lines", "10", "--overlap", "10",
                ]),
                2,
            )
            # Valid public target succeeds
            self.assertEqual(
                bdp.main([
                    "--source-root", str(src), "--files", "app.py",
                    "--classification", "public", "--model", "m", "--out-dir", str(out),
                ]),
                0,
            )
            idx = json.loads((out / "index.json").read_text())
            self.assertEqual(len(idx["chunks"]), 1)


if __name__ == "__main__":
    unittest.main()
