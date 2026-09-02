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
"""Reject a noisy host before starting an M8 measurement schedule."""

from __future__ import annotations

import argparse
import csv
import json
import math
import statistics
import sys
from pathlib import Path


WORKLOAD_FIELDS = (
    "encoding",
    "data_type",
    "distribution",
    "shape",
    "compression",
    "input_order",
    "scan_order",
    "null_density",
    "deletion_shape",
    "cache_mode",
    "concurrency",
    "workload",
    "projection",
    "selectivity",
    "offset_rows",
    "limit_rows",
)


class PreflightError(ValueError):
    """The short B0/B0_REPEAT evidence is incomplete or too noisy."""


def percentile(values: list[float], fraction: float) -> float:
    if not values:
        raise PreflightError("noise preflight has no paired values")
    ordered = sorted(values)
    position = (len(ordered) - 1) * fraction
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return ordered[lower]
    weight = position - lower
    return ordered[lower] * (1.0 - weight) + ordered[upper] * weight


def evaluate(
    rows: list[dict[str, str]],
    min_repetitions: int,
    max_workload_median_deviation: float,
    max_p95_pair_deviation: float,
) -> dict[str, object]:
    if min_repetitions < 2:
        raise PreflightError("noise preflight requires at least two repetitions")
    if not 0 <= max_workload_median_deviation < 1 or not 0 <= max_p95_pair_deviation < 1:
        raise PreflightError("noise thresholds must be in [0, 1)")

    paired: dict[tuple[str, ...], dict[int, dict[str, float]]] = {}
    seen_run_ids: set[str] = set()
    for row in rows:
        variant = row.get("variant", "")
        if variant not in {"B0", "B0_REPEAT"}:
            raise PreflightError(f"unexpected preflight variant: {variant!r}")
        run_id = row.get("run_id", "")
        if not run_id or run_id in seen_run_ids:
            raise PreflightError("missing or duplicate preflight run_id")
        seen_run_ids.add(run_id)
        try:
            repetition = int(row["repetition"])
            qps = float(row.get("qps", row.get("QPS", "")))
        except (KeyError, ValueError) as error:
            raise PreflightError("invalid preflight repetition or QPS") from error
        if repetition < 0 or not math.isfinite(qps) or qps <= 0:
            raise PreflightError("preflight repetition and QPS must be positive")
        try:
            key = tuple(row[field] for field in WORKLOAD_FIELDS)
        except KeyError as error:
            raise PreflightError(f"missing preflight workload field: {error.args[0]}") from error
        variants = paired.setdefault(key, {}).setdefault(repetition, {})
        if variant in variants:
            raise PreflightError("duplicate preflight workload/repetition/variant")
        variants[variant] = qps

    if not paired:
        raise PreflightError("noise preflight CSV is empty")
    pair_deviations: list[float] = []
    workload_median_deviations: list[float] = []
    for key, repetitions in paired.items():
        if len(repetitions) < min_repetitions:
            raise PreflightError(
                f"workload has only {len(repetitions)} paired repetitions; "
                f"requires {min_repetitions}: {key}"
            )
        ratios: list[float] = []
        for variants in repetitions.values():
            if set(variants) != {"B0", "B0_REPEAT"}:
                raise PreflightError(f"unpaired B0/B0_REPEAT evidence: {key}")
            ratio = variants["B0_REPEAT"] / variants["B0"]
            ratios.append(ratio)
            pair_deviations.append(abs(ratio - 1.0))
        workload_median_deviations.append(abs(statistics.median(ratios) - 1.0))

    p95_pair_deviation = percentile(pair_deviations, 0.95)
    max_workload_deviation = max(workload_median_deviations)
    passed = (
        max_workload_deviation <= max_workload_median_deviation
        and p95_pair_deviation <= max_p95_pair_deviation
    )
    return {
        "schema_version": "CCDB-M8-NOISE-PREFLIGHT-1",
        "status": "PASS" if passed else "FAIL",
        "workload_count": len(paired),
        "pair_count": len(pair_deviations),
        "median_pair_deviation": statistics.median(pair_deviations),
        "p95_pair_deviation": p95_pair_deviation,
        "max_workload_median_deviation": max_workload_deviation,
        "threshold_max_workload_median_deviation": max_workload_median_deviation,
        "threshold_p95_pair_deviation": max_p95_pair_deviation,
    }


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--system-csv", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--min-repetitions", type=int, default=3)
    parser.add_argument("--max-workload-median-deviation", type=float, default=0.05)
    parser.add_argument("--max-p95-pair-deviation", type=float, default=0.10)
    return parser.parse_args()


def main() -> int:
    arguments = parse_arguments()
    try:
        with arguments.system_csv.open(newline="", encoding="utf-8") as source:
            report = evaluate(
                list(csv.DictReader(source)),
                arguments.min_repetitions,
                arguments.max_workload_median_deviation,
                arguments.max_p95_pair_deviation,
            )
    except (OSError, PreflightError) as error:
        print(f"M8 noise preflight failed: {error}", file=sys.stderr)
        return 2
    arguments.output.parent.mkdir(parents=True, exist_ok=True)
    arguments.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(report, sort_keys=True))
    return 0 if report["status"] == "PASS" else 2


if __name__ == "__main__":
    raise SystemExit(main())
