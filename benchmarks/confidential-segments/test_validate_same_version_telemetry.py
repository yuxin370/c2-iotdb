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

from validate_same_version_telemetry import (
    bootstrap_median_interval,
    check_operator_contract,
    check_required_operator_modes,
    coefficient_of_variation,
    median_absolute_deviation_ratio,
)


def test_operator_contract_accepts_paper_matrix() -> None:
    failures: list[str] = []
    check_operator_contract(
        {
            "operator_modes": [
                {"operatorType": "Filter", "encoding": "RLE", "mode": "DIRECT"},
                {"operatorType": "Aggregation", "encoding": "TS_2DIFF", "mode": "DIRECT"},
                {"operatorType": "Expression", "encoding": "TS_2DIFF", "mode": "PARTIAL"},
            ]
        },
        failures,
        "sample",
    )
    assert failures == []


def test_operator_contract_rejects_hidden_rle_fallback() -> None:
    failures: list[str] = []
    check_operator_contract(
        {
            "operator_modes": [
                {
                    "operatorType": "Filter",
                    "encoding": "RLE",
                    "mode": "SCALAR_FALLBACK",
                }
            ]
        },
        failures,
        "sample",
    )
    assert "expected Filter:RLE:DIRECT" in failures[0]


def test_noise_statistics() -> None:
    assert coefficient_of_variation([10, 10, 10]) == 0
    assert median_absolute_deviation_ratio([9, 10, 11]) == 0.1


def test_required_modes_reject_missing_window() -> None:
    failures: list[str] = []
    check_required_operator_modes(
        {
            "operator_modes": [
                {"operatorType": "Aggregation", "encoding": "RLE", "mode": "DIRECT"}
            ]
        },
        "Q2",
        failures,
        "sample",
    )
    assert failures == ["sample: required Window:RLE:DIRECT was not recorded"]


def test_bootstrap_interval_is_deterministic() -> None:
    assert bootstrap_median_interval([0.9, 1.0, 1.1], "Q1") == bootstrap_median_interval(
        [0.9, 1.0, 1.1], "Q1"
    )
