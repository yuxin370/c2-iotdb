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
"""Unit tests for the short M8 host-noise gate."""

from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path


PREFLIGHT_PATH = Path(__file__).with_name("check_m8_noise_preflight.py")
SPEC = importlib.util.spec_from_file_location("check_m8_noise_preflight", PREFLIGHT_PATH)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError(f"cannot load {PREFLIGHT_PATH}")
preflight = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(preflight)


def row(variant: str, repetition: int, qps: float, workload: str = "point") -> dict[str, str]:
    result = {field: "default" for field in preflight.WORKLOAD_FIELDS}
    result.update(
        {
            "variant": variant,
            "repetition": str(repetition),
            "qps": str(qps),
            "run_id": f"{variant}-{repetition}-{workload}",
            "workload": workload,
        }
    )
    return result


class NoisePreflightTest(unittest.TestCase):

    def test_quiet_paired_evidence_passes(self) -> None:
        rows: list[dict[str, str]] = []
        for repetition, ratio in enumerate((1.01, 0.99, 1.02)):
            rows.append(row("B0", repetition, 100.0))
            rows.append(row("B0_REPEAT", repetition, 100.0 * ratio))
        report = preflight.evaluate(rows, 3, 0.05, 0.10)
        self.assertEqual("PASS", report["status"])
        self.assertEqual(3, report["pair_count"])

    def test_systematic_drift_fails(self) -> None:
        rows: list[dict[str, str]] = []
        for repetition in range(3):
            rows.append(row("B0", repetition, 100.0))
            rows.append(row("B0_REPEAT", repetition, 80.0))
        report = preflight.evaluate(rows, 3, 0.05, 0.10)
        self.assertEqual("FAIL", report["status"])

    def test_missing_pair_is_rejected(self) -> None:
        rows = [row("B0", repetition, 100.0) for repetition in range(3)]
        with self.assertRaisesRegex(preflight.PreflightError, "unpaired"):
            preflight.evaluate(rows, 3, 0.05, 0.10)


if __name__ == "__main__":
    unittest.main()
