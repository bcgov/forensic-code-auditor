from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import simulate_audit_workflow as saw


class SimulateAuditWorkflowTests(unittest.TestCase):
    def test_end_to_end_dag_simulation_passes(self):
        result = saw.simulate()
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["waves"], "W0-W5")
        self.assertGreaterEqual(result["operations"], 1)


if __name__ == "__main__":
    unittest.main()
