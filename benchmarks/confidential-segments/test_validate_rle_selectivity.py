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

from validate_rle_selectivity import published_result_class


class PublishedResultClassTest(unittest.TestCase):
    def test_formal_result_is_publishable_only_after_all_gates_pass(self) -> None:
        self.assertEqual("FORMAL", published_result_class("FORMAL", [], []))
        self.assertEqual(
            "DIAGNOSTIC_NOISE_FAILED",
            published_result_class("FORMAL", [], ["unstable short query"]),
        )
        self.assertEqual(
            "FORMAL_MECHANISM_ONLY",
            published_result_class(
                "FORMAL",
                [],
                ["unstable short query"],
                allow_mechanism_only=True,
            ),
        )
        self.assertEqual(
            "INVALID_HARD_GATE",
            published_result_class("FORMAL", ["wrong result"], []),
        )

    def test_diagnostic_protocol_stays_diagnostic_when_valid(self) -> None:
        self.assertEqual("DIAGNOSTIC", published_result_class("DIAGNOSTIC", [], []))


if __name__ == "__main__":
    unittest.main()
