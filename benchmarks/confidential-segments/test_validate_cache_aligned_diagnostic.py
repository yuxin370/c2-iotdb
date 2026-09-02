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

from validate_cache_aligned_diagnostic import (
    noise_gate_failed,
    relative_median_drift,
    values_are_stable,
)


def test_path_counter_stability() -> None:
    assert values_are_stable([{"pages_selected": 4}, {"pages_selected": 4}], "pages_selected")
    assert not values_are_stable(
        [{"pages_selected": 4}, {"pages_selected": 5}], "pages_selected"
    )


def test_noise_gate_keeps_existing_and_rule() -> None:
    assert not noise_gate_failed([90, 100, 110])
    assert noise_gate_failed([50, 50, 50, 150, 150, 150])


def test_block_drift_uses_symmetric_denominator() -> None:
    assert relative_median_drift([100, 100], [104, 104]) < 0.05
    assert relative_median_drift([100, 100], [110, 110]) > 0.05
