import json
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]


class TestQarkeRegressionInvariants(unittest.TestCase):
    def test_security_policy_invariants_locked(self) -> None:
        policy = (REPO_ROOT / "engineering" / "security_policy.yaml").read_text(encoding="utf-8")
        for token in ('version: "1.5"', "4194304", "ChaCha20-Poly1305", "ML-KEM-768", "ML-KEM-1024", "Ed25519", "ML-DSA-65"):
            self.assertIn(token, policy)

    def test_report_schema_valid_json(self) -> None:
        schema = json.loads((REPO_ROOT / "engineering" / "report_schema.json").read_text(encoding="utf-8"))
        self.assertEqual(schema["properties"]["schema_version"]["const"], "1.0")

    def test_qarke_doctor_json_contract(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(REPO_ROOT / "qarke"), "doctor", "--json"],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(proc.returncode, 0)
        data = json.loads(proc.stdout)
        self.assertEqual(data["result"]["status"], "PASS")
        self.assertEqual(data["findings"], [])


if __name__ == "__main__":
    unittest.main()
