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
"""Unit tests for the immediate M8 host-load gate."""

from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path


CHECK_PATH = Path(__file__).with_name("check_m8_host_load.py")
SPEC = importlib.util.spec_from_file_location("check_m8_host_load", CHECK_PATH)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError(f"cannot load {CHECK_PATH}")
host_load = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(host_load)


class HostLoadTest(unittest.TestCase):

    def test_parses_aggregate_cpu_counters(self) -> None:
        self.assertEqual((380, 150), host_load.parse_cpu_totals("cpu 10 20 30 100 50 40 60 70"))

    def test_calculates_busy_fraction(self) -> None:
        self.assertAlmostEqual(0.75, host_load.cpu_utilization((100, 40), (200, 65)))

    def test_parses_cpu_set(self) -> None:
        self.assertEqual({0, 1, 2, 7, 9, 10}, host_load.parse_cpu_set("0-2,7,9-10"))

    def test_rejects_descending_cpu_range(self) -> None:
        with self.assertRaises(host_load.HostLoadError):
            host_load.parse_cpu_set("7-3")

    def test_rejects_busy_host(self) -> None:
        self.assertEqual("FAIL", host_load.evaluate(0.9, 0.75, 1.0)["status"])

    def test_accepts_quiet_host(self) -> None:
        self.assertEqual("PASS", host_load.evaluate(0.2, 0.75, 1.0)["status"])

    def test_rejects_one_saturated_core_when_average_is_quiet(self) -> None:
        report = host_load.evaluate(0.35, 0.75, 2.0, 0.99, 31)
        self.assertEqual("FAIL", report["status"])
        self.assertEqual(31, report["hottest_cpu"])
        self.assertEqual(
            ["maximum_observed_core_utilization"], report["failure_reasons"]
        )


if __name__ == "__main__":
    unittest.main()
