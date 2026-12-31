"""Unit tests for scripts/aggregate_audits.py.

Key Input Dependencies:
    - scripts/aggregate_audits.py

Usage:
    python3 -m unittest discover -s .apm/skills/forensic-code-auditor/tests -p "test_aggregate_audits.py" -v

Index:
    AggregateAuditsTests
"""

from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))

import aggregate_audits as aa


# Verify conservative assurance, ID namespacing, and combined presentation output.
class AggregateAuditsTests(unittest.TestCase):
    """Tests for multi-workspace audit aggregation."""

    def _write_ws(self, root: Path, name: str, assurance: str, conclusion: str, findings: list[dict]) -> Path:
        ws = root / name
        ws.mkdir(parents=True)
        report = {
            "schema_version": 2,
            "source_snapshot": {"id": name},
            "assurance": assurance,
            "conclusion": conclusion,
            "scope": {"categories": [{"category": "ui_entry", "status": "reviewed", "critical": True, "operation_ids": ["OP-1"], "evidence": [], "limitations": [f"lim-{name}"]}]},
            "operations": [{"id": "OP-1", "class": "policy", "status": "complete", "reason": "", "completion": {}}],
            "findings": findings,
        }
        (ws / "report.json").write_text(json.dumps(report), encoding="utf-8")
        (ws / "platform-advisories.json").write_text(
            json.dumps({"advisories": [{"id": "CVE-2026-0001", "severity": "CRITICAL"}]}),
            encoding="utf-8",
        )
        return ws

    def test_aggregates_heterogeneous_workspaces_conservatively(self) -> None:
        """Combining VERIFIED_SCOPE/INCONCLUSIVE and PARTIAL/FINDINGS_REPORTED caps assurance at PARTIAL and namespaces duplicate IDs."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ws1 = self._write_ws(root, "ws-12c", "VERIFIED_SCOPE", "INCONCLUSIVE", [
                {"id": "F-001", "operation_id": "OP-1", "category": "PERIMETER-BYPASS", "tags": [], "severity": "CRITICAL", "evidence_status": "NON LIQUET", "verification": "NOT_VERIFIED", "location": {"path": "a", "line": 1}},
            ])
            ws2 = self._write_ws(root, "ws-14c", "PARTIAL", "FINDINGS_REPORTED", [
                {"id": "F-001", "operation_id": "OP-1", "category": "AUTHZ-BYPASS", "tags": [], "severity": "HIGH", "evidence_status": "CONFIRMED", "verification": "STATIC_PROVEN", "location": {"path": "b", "line": 2}},
            ])
            out = root / "rollup"
            paths = aa.aggregate_workspaces([ws1, ws2], out, title="Test Rollup")
            rep = json.loads(paths["report"].read_text(encoding="utf-8"))
            pres = json.loads(paths["presentation"].read_text(encoding="utf-8"))
            manifest = json.loads(paths["manifest"].read_text(encoding="utf-8"))

            self.assertEqual(rep["assurance"], "PARTIAL")
            self.assertEqual(rep["conclusion"], "FINDINGS_REPORTED")
            self.assertEqual(rep["source_snapshot"]["id"], "aggregated-2-workspaces")
            self.assertEqual(len(rep["findings"]), 2)
            fids = {f["id"] for f in rep["findings"]}
            self.assertEqual(fids, {"F-001", "ws-14c:F-001"})
            self.assertIn("remediation_assessment", pres)
            self.assertEqual(len(pres["remediation_assessment"]["historical_research"]), 2)
            self.assertEqual(pres["remediation_assessment"]["historical_research"][0]["raw_critical"], 1)
            buckets = {d["id"]: d["deployment_bucket"] for d in pres["remediation_assessment"]["decisions"]}
            self.assertEqual(buckets["F-001"], "VERIFICATION_PENDING")
            self.assertEqual(buckets["ws-14c:F-001"], "CONFIRMED_AFFECTED")
            comp0 = pres["remediation_assessment"]["components"][0]
            for req_key in ("name", "version", "inventory_status", "installation_evidenced", "support_status", "patch_eligibility", "deployment_critical_count", "deployment_high_count", "verification_status", "recommended_path"):
                self.assertIn(req_key, comp0)
            self.assertEqual(manifest["total_findings"], 2)
            self.assertIn("Test Rollup", paths["markdown"].read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
