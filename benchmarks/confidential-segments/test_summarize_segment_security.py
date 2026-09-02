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
import importlib.util
import json
import subprocess
import tempfile
import unittest
import xml.etree.ElementTree as element_tree
from pathlib import Path


SCRIPT = Path(__file__).with_name("summarize_segment_security.py")
SPEC = importlib.util.spec_from_file_location("summarize_segment_security", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class SummarizeSegmentSecurityTest(unittest.TestCase):
    def test_requires_all_security_cases_and_validates_lifecycle(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            reports = root / "reports"
            reports.mkdir()
            by_class: dict[str, list[str]] = {}
            for _, test_class, test_method, _, _ in MODULE.SECURITY_CASES:
                by_class.setdefault(test_class, []).append(test_method)
            for test_class, methods in by_class.items():
                suite = element_tree.Element("testsuite", name=test_class)
                for method in methods:
                    element_tree.SubElement(
                        suite, "testcase", classname=f"example.{test_class}", name=method
                    )
                element_tree.ElementTree(suite).write(
                    reports / f"TEST-example.{test_class}.xml", encoding="utf-8"
                )

            lifecycle = root / "lifecycle.csv"
            with lifecycle.open("w", encoding="utf-8", newline="") as output:
                writer = csv.writer(output)
                for index in range(12):
                    point = "AFTER_ATOMIC_REPLACEMENT" if index == 11 else f"POINT_{index}"
                    generation = 2 if index == 11 else 1
                    writer.writerow(
                        [point, 93, 93, generation, generation, 5, "a" * 64, 7, 0, "true", "true"]
                    )

            output_csv = root / "security.csv"
            output_json = root / "summary.json"
            datanode_health_json = root / "datanode-health.json"
            datanode_health_json.write_text(
                json.dumps({"status": "PASS", "result_class": "FORMAL_CORRECTNESS"}),
                encoding="utf-8",
            )
            datanode_health_csv = root / "datanode-health.csv"
            with datanode_health_csv.open("w", encoding="utf-8", newline="") as output:
                writer = csv.DictWriter(output, fieldnames=MODULE.OUTPUT_COLUMNS)
                writer.writeheader()
                writer.writerow(
                    {
                        "result_class": "FORMAL_CORRECTNESS",
                        "category": "DATANODE_POST_TAMPER_HEALTH",
                        "fault": "authenticated_container_ciphertext_modified",
                        "status": "PASS",
                        "failure_detected": "true",
                        "rows_returned_before_failure": "0",
                        "fallback_attempted": "false",
                        "partial_output_created": "false",
                        "runtime_healthy_after_failure": "true",
                    }
                )
            result = subprocess.run(
                [
                    "python3",
                    str(SCRIPT),
                    "--surefire-dir",
                    str(reports),
                    "--lifecycle-csv",
                    str(lifecycle),
                    "--output-csv",
                    str(output_csv),
                    "--output-json",
                    str(output_json),
                    "--datanode-health-json",
                    str(datanode_health_json),
                    "--datanode-health-csv",
                    str(datanode_health_csv),
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            self.assertIn("SEGMENT_SECURITY_SUMMARY_PASS", result.stdout)
            summary = json.loads(output_json.read_text(encoding="utf-8"))
            self.assertEqual("PASS", summary["status"])
            self.assertEqual(12, summary["crash_failpoint_count"])
            self.assertEqual(len(MODULE.SECURITY_CASES), summary["tamper_test_count"])
            self.assertEqual(14, summary["post_failure_runtime_health_verified_count"])
            self.assertEqual(1, summary["tamper_runtime_health_verified_count"])
            self.assertEqual(12, summary["crash_runtime_health_verified_count"])
            self.assertEqual(1, summary["datanode_post_tamper_test_count"])


if __name__ == "__main__":
    unittest.main()
