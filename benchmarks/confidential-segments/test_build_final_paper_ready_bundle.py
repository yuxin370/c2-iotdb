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

import unittest

from build_final_paper_ready_bundle import (
    BundleError,
    evaluation_is_complete,
    geometric_mean,
    require_status,
)


class FinalBundleGateTest(unittest.TestCase):
    def test_geometric_mean_matches_frozen_ratio_math(self) -> None:
        self.assertAlmostEqual(2.0, geometric_mean([1.0, 4.0]))

    def test_noise_failure_blocks_formal_publication(self) -> None:
        with self.assertRaises(BundleError):
            require_status(
                {
                    "status": "FAIL",
                    "hard_gate_status": "PASS",
                    "noise_gate_status": "FAIL",
                    "result_class": "DIAGNOSTIC_NOISE_FAILED",
                },
                "selectivity",
                "FORMAL",
            )

    def test_diagnostic_production_result_is_not_formal(self) -> None:
        with self.assertRaises(BundleError):
            require_status(
                {"status": "PASS", "result_class": "DIAGNOSTIC"},
                "production",
                "FORMAL",
            )

    def test_mechanism_only_selectivity_allows_advisory_noise(self) -> None:
        require_status(
            {
                "status": "PASS",
                "hard_gate_status": "PASS",
                "noise_gate_status": "FAIL",
                "result_class": "FORMAL_MECHANISM_ONLY",
            },
            "selectivity",
            {"FORMAL", "FORMAL_MECHANISM_ONLY"},
            allow_advisory_noise=True,
        )

    def test_scoped_evidence_is_not_mislabeled_complete(self) -> None:
        self.assertFalse(
            evaluation_is_complete(
                {
                    "result_class": "FORMAL_MECHANISM_ONLY",
                    "latency_metrics_publishable": False,
                },
                {
                    "result_class": "FORMAL_BOUNDED_SUBSET_POLICY_ONLY",
                    "query_scope": "BOUNDED_SUBSET",
                    "latency_metrics_publishable": False,
                },
            )
        )

    def test_full_publishable_evidence_is_complete(self) -> None:
        self.assertTrue(
            evaluation_is_complete(
                {"result_class": "FORMAL", "latency_metrics_publishable": True},
                {
                    "result_class": "FORMAL",
                    "query_scope": "FULL_QUERY_SET",
                    "latency_metrics_publishable": True,
                },
            )
        )


if __name__ == "__main__":
    unittest.main()
