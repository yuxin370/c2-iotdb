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

import unittest

from select_m8_quiet_cpu_set import CpuSelectionError, format_cpu_set, select_partition


class SelectM8QuietCpuSetTest(unittest.TestCase):
    def test_formats_compact_cpu_list(self) -> None:
        self.assertEqual("1-3,7,9-10", format_cpu_set([3, 2, 1, 7, 9, 10]))

    def test_selects_one_smt_thread_per_physical_core_on_one_node(self) -> None:
        topology = {
            0: (0, 0, 0),
            4: (0, 0, 0),
            1: (0, 0, 1),
            5: (0, 0, 1),
            2: (0, 0, 2),
            6: (0, 0, 2),
            8: (1, 1, 8),
            9: (1, 1, 9),
            10: (1, 1, 10),
        }
        samples = {
            0: [0.9, 0.9],
            4: [0.1, 0.2],
            1: [0.2, 0.2],
            5: [0.8, 0.8],
            2: [0.3, 0.3],
            6: [0.4, 0.4],
            8: [0.5, 0.5],
            9: [0.5, 0.5],
            10: [0.5, 0.5],
        }

        result = select_partition(topology, samples, 2, 1, 0.75)

        self.assertEqual(0, result["numa_node"])
        self.assertEqual({1, 2, 4}, set(result["server_cpus"] + result["client_cpus"]))
        self.assertNotIn(0, result["server_cpus"] + result["client_cpus"])

    def test_rejects_when_no_node_has_enough_quiet_physical_cores(self) -> None:
        with self.assertRaises(CpuSelectionError):
            select_partition(
                {0: (0, 0, 0), 1: (1, 1, 1)},
                {0: [0.1], 1: [0.1]},
                1,
                1,
                0.75,
            )

    def test_honors_required_numa_node(self) -> None:
        topology = {
            0: (0, 0, 0),
            1: (0, 0, 1),
            2: (1, 1, 2),
            3: (1, 1, 3),
        }
        samples = {cpu: [0.1] for cpu in topology}

        result = select_partition(topology, samples, 1, 1, 0.75, required_numa_node=1)

        self.assertEqual(1, result["numa_node"])
        self.assertEqual({2, 3}, set(result["server_cpus"] + result["client_cpus"]))


if __name__ == "__main__":
    unittest.main()
