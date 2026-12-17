"""Tests that version verdicts reach the presentation, the HTML and the validator.

Dependencies: advisories_to_presentation, platform_advisories, render_assessment, validate_assessment.
Usage: python3 -m unittest tests/test_advisories_to_presentation.py -v
"""
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import advisories_to_presentation as atp
import platform_advisories as pa
import render_assessment as ra
import validate_assessment as va


def inventory(path):
    pa.declare_component(path, "Oracle Forms", "12.2.1.3.0", role="deployed", source_copy="OWNER STATEMENT", include_stack=False)
    data = pa.load_inventory(path)
    for cve, score in (("CVE-2026-83099", 10.0), ("CVE-2026-83098", 9.8)):
        pa.merge_advisory(data, {
            "advisory_id": cve, "component": "Oracle Forms", "queried_version": "12.2.1.3.0",
            "affected_versions": ["12.2.1.19.0", "14.1.2.0.0"], "cvss_score": score,
            "sources": ["nvd_api_v2"], "summary": "Vulnerability in the Oracle Forms product.",
        })
    pa.save_inventory(path, data)
    return data


class AdvisoriesToPresentationTests(unittest.TestCase):
    def test_section_carries_presumed_verdict_and_renders(self):
        with tempfile.TemporaryDirectory() as tmp:
            inv = Path(tmp) / "platform-advisories.json"
            data = inventory(inv)
            section, skipped = atp.build_section(data)
            self.assertEqual(skipped, [])
            self.assertEqual([e["advisory_id"] for e in section["entries"]], ["CVE-2026-83098", "CVE-2026-83099"])
            for entry in section["entries"]:
                self.assertEqual(entry["version_assessment"], "PRESUMED_AFFECTED_EARLIER_THAN_LISTED")
                self.assertEqual(entry["applicability"], "POTENTIAL - VERSION UNVERIFIED")
                self.assertEqual(entry["source_copy"], "OWNER STATEMENT")
            methodology = {
                "heading": "How this assessment was done", "purpose": "methodology",
                "entries": [{"topic": t, "heading": t, "text": "Vendor advisories were enumerated from NVD and reconciled."}
                            for t in ("scope", "techniques", "verification", "risk_areas")],
            }
            presentation = {"schema_version": 1, "sections": [methodology, section]}
            ra.validate_presentation(presentation)
            html = ra.render_known_vulnerability(section["entries"][1])
            self.assertIn("12.2.1.3.0: PRESUMED_AFFECTED_EARLIER_THAN_LISTED", html)

    def test_not_applicable_is_skipped_and_cannot_contradict_a_verdict(self):
        with tempfile.TemporaryDirectory() as tmp:
            inv = Path(tmp) / "platform-advisories.json"
            data = inventory(inv)
            data["advisories"][0]["applicability"] = "NOT APPLICABLE"
            section, skipped = atp.build_section(data)
            self.assertEqual(len(section["entries"]), 1)
            self.assertEqual(len(skipped), 1)
            entry = dict(atp.build_entry(data["advisories"][0], data["components"][0]), applicability="NOT APPLICABLE")
            errors = []
            va._validate_vuln_entry(entry, [], {}, [], errors, None)
            self.assertTrue(any("cannot clear it" in e for e in errors))

    def test_cli_writes_section_and_refuses_in_place_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            inv = Path(tmp) / "platform-advisories.json"
            inventory(inv)
            out = Path(tmp) / "section.json"
            self.assertEqual(atp.main(["--inventory", str(inv), "--output", str(out)]), 0)
            self.assertEqual(len(json.loads(out.read_text(encoding="utf-8"))["entries"]), 2)
            self.assertEqual(atp.main(["--inventory", str(inv), "--output", str(inv)]), 2)


if __name__ == "__main__":
    unittest.main()
