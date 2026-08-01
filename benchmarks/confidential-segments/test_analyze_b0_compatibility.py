#!/usr/bin/env python3
"""Contract tests for the frozen-B0 compatibility analyzer."""

from __future__ import annotations

import csv
import hashlib
import tempfile
import unittest
from pathlib import Path

import analyze_b0_compatibility as analyzer


class AnalyzeB0CompatibilityTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.fixtures = self.root / "fixtures"
        self.fixtures.mkdir()
        self.b0 = "b0-identity"
        self.final = "final-identity"

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def rows(self) -> list[dict[str, str]]:
        result = []
        logical_digest = hashlib.sha256(b"logical-result").hexdigest()
        for index, (case_id, expected) in enumerate(analyzer.EXPECTED_CASES.items()):
            writer, reader, outcome, failure, version = expected
            fixture = self.fixtures / f"fixture-{index}.tsfile"
            fixture.write_bytes(f"fixture-{index}".encode())
            success = outcome == "SUCCESS"
            result.append(
                {
                    "case_id": case_id,
                    "fixture": fixture.name,
                    "writer_identity": {
                        "B0": self.b0,
                        "FINAL": self.final,
                        "PROTOTYPE": "PROTOTYPE",
                    }[writer],
                    "reader_identity": {"B0": self.b0, "FINAL": self.final}[reader],
                    "expected_outcome": outcome,
                    "actual_outcome": outcome,
                    "failure_classification": failure,
                    "file_version": version,
                    "rows": "128" if success else "0",
                    "result_digest": logical_digest if success else "",
                    "fixture_sha256": analyzer.file_sha256(fixture),
                    "status": "PASS",
                }
            )
        return result

    def write_csv(self, rows: list[dict[str, str]]) -> Path:
        path = self.root / "compatibility.csv"
        with path.open("w", newline="", encoding="utf-8") as output:
            writer = csv.DictWriter(output, fieldnames=sorted(analyzer.REQUIRED_COLUMNS))
            writer.writeheader()
            writer.writerows(rows)
        return path

    def test_accepts_complete_matrix(self) -> None:
        rows = analyzer.validate(self.write_csv(self.rows()), self.fixtures, self.b0, self.final)
        self.assertEqual(len(analyzer.EXPECTED_CASES), len(rows))

    def test_rejects_missing_case(self) -> None:
        with self.assertRaises(analyzer.EvidenceError):
            analyzer.validate(
                self.write_csv(self.rows()[:-1]), self.fixtures, self.b0, self.final
            )

    def test_rejects_digest_mismatch(self) -> None:
        rows = self.rows()
        rows[0]["fixture_sha256"] = "0" * 64
        with self.assertRaises(analyzer.EvidenceError):
            analyzer.validate(self.write_csv(rows), self.fixtures, self.b0, self.final)

    def test_rejects_accepted_secure_failure(self) -> None:
        rows = self.rows()
        target = next(row for row in rows if row["case_id"] == "final_v5_missing_key")
        target["actual_outcome"] = "SUCCESS"
        with self.assertRaises(analyzer.EvidenceError):
            analyzer.validate(self.write_csv(rows), self.fixtures, self.b0, self.final)


if __name__ == "__main__":
    unittest.main()
