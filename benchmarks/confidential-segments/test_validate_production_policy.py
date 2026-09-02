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

import math
import unittest

from validate_production_policy import (
    geometric_mean,
    production_evidence_class,
    production_protocol_result_class,
)
from validate_rle_selectivity import published_result_class


class ProductionPolicyMathTest(unittest.TestCase):
    def test_geometric_mean(self) -> None:
        self.assertTrue(math.isclose(2.0, geometric_mean([1.0, 4.0])))

    def test_geometric_mean_rejects_non_positive_input(self) -> None:
        with self.assertRaises(ValueError):
            geometric_mean([1.0, 0.0])

    def test_short_protocol_cannot_be_published_as_formal(self) -> None:
        self.assertEqual(
            "DIAGNOSTIC", published_result_class("DIAGNOSTIC", [], [])
        )

    def test_full_and_bounded_formal_protocols_are_distinguished(self) -> None:
        self.assertEqual(
            "FORMAL",
            production_protocol_result_class(
                {(5, 5)}, {"Q1", "Q2", "Q3", "Q8", "QT2", "QT3"}
            ),
        )
        self.assertEqual(
            "FORMAL_BOUNDED_SUBSET",
            production_protocol_result_class({(5, 5)}, {"Q1", "Q2", "Q3"}),
        )

    def test_noisy_bounded_protocol_publishes_only_policy_mechanism(self) -> None:
        self.assertEqual(
            "FORMAL_BOUNDED_SUBSET_POLICY_ONLY",
            production_evidence_class(
                "FORMAL_BOUNDED_SUBSET", [], ["shared host drift"]
            ),
        )


if __name__ == "__main__":
    unittest.main()
