#!/usr/bin/env python3
#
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
"""Unit tests for the concise M8 core result summarizer."""

from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path


SUMMARY_PATH = Path(__file__).with_name("summarize_m8_core.py")
SPEC = importlib.util.spec_from_file_location("summarize_m8_core", SUMMARY_PATH)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError(f"cannot load {SUMMARY_PATH}")
summary = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(summary)


def row(variant: str, repetition: int, workload: str, qps: float) -> dict[str, str]:
    result = {field: "default" for field in summary.REQUIRED_FIELDS}
    result.update(
        {
            "variant": variant,
            "repetition": str(repetition),
            "encoding": "RLE",
            "data_type": "INT64",
            "distribution": "long_runs",
            "shape": "aligned",
            "compression": "UNCOMPRESSED",
            "dataset_sha256": "abc",
            "cache_mode": "warm_cache",
            "concurrency": "1",
            "workload": workload,
            "qps": str(qps),
            "correct": "true",
            "expected_rows": "10",
            "actual_rows": "10",
            "expected_digest": f"digest-{workload}",
            "actual_digest": f"digest-{workload}",
            "logical_raw_bytes": "1000",
            "file_size_bytes": "250" if variant == "B0" else "300",
            "execution_mode": "LEGACY_V4" if variant == "B0" else "AUTHENTICATED_DIRECT",
            "fallback_reason": "NONE",
        }
    )
    return result


class CoreSummaryTest(unittest.TestCase):

    def test_paired_results_report_size_and_throughput(self) -> None:
        rows: list[dict[str, str]] = []
        for repetition in range(3):
            for workload in ("point", "offset_10_limit_100"):
                rows.append(row("B0", repetition, workload, 100.0))
                rows.append(row("SECURE", repetition, workload, 80.0))
        compression, throughput, report = summary.summarize(rows, 3)
        self.assertEqual("PASS", report["status"])
        self.assertEqual(1.2, compression[0]["secure_to_b0_size_ratio"])
        self.assertEqual(0.8, throughput[0]["secure_to_b0_qps_ratio"])
        self.assertEqual(6, report["paired_query_repetitions"])
        self.assertEqual(0, report["fallback_query_case_count"])

    def test_cross_variant_result_mismatch_is_rejected(self) -> None:
        baseline = row("B0", 0, "point", 100.0)
        secure = row("SECURE", 0, "point", 80.0)
        secure["actual_digest"] = "different"
        secure["expected_digest"] = "different"
        with self.assertRaisesRegex(summary.CoreSummaryError, "results differ"):
            summary.summarize([baseline, secure], 1)

    def test_missing_repetition_is_rejected(self) -> None:
        rows = [row("B0", 0, "point", 100.0), row("SECURE", 0, "point", 80.0)]
        with self.assertRaisesRegex(summary.CoreSummaryError, "too few repetitions"):
            summary.summarize(rows, 2)


if __name__ == "__main__":
    unittest.main()
