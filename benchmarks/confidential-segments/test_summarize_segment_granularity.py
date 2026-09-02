#!/usr/bin/env python3

# Licensed to the Apache Software Foundation (ASF) under one
# or more contributor license agreements.  See the NOTICE file
# distributed with this work for additional information
# regarding copyright ownership.  The ASF licenses this file
# to you under the Apache License, Version 2.0 (the
# "License"); you may not use this file except in compliance
# with the License.  You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing,
# software distributed under the License is distributed on an
# "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
# KIND, either express or implied.  See the License for the
# specific language governing permissions and limitations
# under the License.

from __future__ import annotations

import csv
import json
import subprocess
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).with_name("summarize_segment_granularity.py")


class SummarizeSegmentGranularityTest(unittest.TestCase):
    def write_candidate(
        self,
        root: Path,
        label: str,
        storage_ratio: float,
        speedup: float,
        reduction: float,
        status: str = "PASS",
    ) -> tuple[Path, Path]:
        run = root / label
        validated = run / "validated"
        validated.mkdir(parents=True)
        (validated / "summary.json").write_text(
            json.dumps({"status": status, "hard_failures": []}), encoding="utf-8"
        )
        with (validated / "mode-comparison.csv").open(
            "w", encoding="utf-8", newline=""
        ) as output:
            writer = csv.DictWriter(
                output,
                fieldnames=("query_id", "selective_speedup", "decryption_reduction"),
            )
            writer.writeheader()
            writer.writerow(
                {
                    "query_id": "Q",
                    "selective_speedup": speedup,
                    "decryption_reduction": reduction,
                }
            )
        manifest = root / f"{label}.manifest.json"
        manifest.write_text(
            json.dumps(
                {
                    "source_bytes": 1000,
                    "target_bytes": round(1000 * storage_ratio),
                    "storage_ratio": storage_ratio,
                    "segment_logical_positions": int(label),
                    "segment_granularity": "FIXED_LOGICAL_POSITION_CAP",
                }
            ),
            encoding="utf-8",
        )
        return run, manifest

    def test_selects_balanced_candidate_and_rejects_no_reduction(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            small = self.write_candidate(root, "256", 1.60, 1.20, 0.35)
            balanced = self.write_candidate(root, "1024", 1.25, 1.30, 0.30)
            coarse = self.write_candidate(root, "16384", 1.05, 1.00, 0.00, "FAIL")
            output_csv = root / "result.csv"
            output_json = root / "result.json"
            command = ["python3", str(SCRIPT)]
            for label, candidate in (("256", small), ("1024", balanced), ("16384", coarse)):
                command.extend(("--candidate", label, str(candidate[0]), str(candidate[1])))
            command.extend(("--output-csv", str(output_csv), "--output-json", str(output_json)))
            subprocess.run(command, check=True, capture_output=True, text=True)

            document = json.loads(output_json.read_text(encoding="utf-8"))
            self.assertEqual("TUNING", document["result_class"])
            self.assertEqual("1024", document["selected_default"])
            with output_csv.open(encoding="utf-8", newline="") as source:
                rows = list(csv.DictReader(source))
            self.assertEqual("False", rows[2]["eligible"])


if __name__ == "__main__":
    unittest.main()
