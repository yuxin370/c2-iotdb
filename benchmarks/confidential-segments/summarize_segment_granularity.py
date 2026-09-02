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

"""Summarize tuning-only authenticated-segment granularity experiments."""

from __future__ import annotations

import argparse
import csv
import json
import math
import statistics
from pathlib import Path
from typing import Any


def load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def load_csv(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8", newline="") as source:
        return list(csv.DictReader(source))


def geometric_mean(values: list[float]) -> float:
    if not values or any(value <= 0 for value in values):
        raise ValueError("geometric mean requires positive values")
    return math.exp(statistics.fmean(math.log(value) for value in values))


def normalized_benefit(value: float, values: list[float], lower_is_better: bool) -> float:
    minimum = min(values)
    maximum = max(values)
    if math.isclose(minimum, maximum):
        return 1.0
    if lower_is_better:
        return (maximum - value) / (maximum - minimum)
    return (value - minimum) / (maximum - minimum)


def parse_candidate(values: list[str]) -> tuple[str, Path, Path]:
    label, run_dir, manifest = values
    return label, Path(run_dir).resolve(), Path(manifest).resolve()


def summarize_candidate(label: str, run_dir: Path, manifest_path: Path) -> dict[str, Any]:
    summary = load_json(run_dir / "validated" / "summary.json")
    comparisons = load_csv(run_dir / "validated" / "mode-comparison.csv")
    manifest = load_json(manifest_path)
    if not comparisons:
        raise ValueError(f"{label}: no query comparisons")
    source_bytes = int(manifest["source_bytes"])
    target_bytes = int(manifest["target_bytes"])
    storage_ratio = float(manifest["storage_ratio"])
    if source_bytes <= 0 or target_bytes <= 0 or storage_ratio < 1:
        raise ValueError(f"{label}: invalid storage manifest")
    speedups = [float(row["selective_speedup"]) for row in comparisons]
    reductions = [float(row["decryption_reduction"]) for row in comparisons]
    strict_reduction = any(value > 0 for value in reductions)
    return {
        "result_class": "TUNING",
        "granularity_label": label,
        "segment_logical_positions": int(manifest.get("segment_logical_positions", 0)),
        "segment_granularity": manifest.get("segment_granularity", "ADAPTIVE_COST_MODEL"),
        "validation_status": summary["status"],
        "validation_failures": list(summary.get("hard_failures", [])),
        "query_count": len(comparisons),
        "source_bytes": source_bytes,
        "target_bytes": target_bytes,
        "storage_ratio": storage_ratio,
        "storage_overhead_fraction": storage_ratio - 1,
        "mean_decryption_reduction": statistics.fmean(reductions),
        "maximum_decryption_reduction": max(reductions),
        "geomean_selective_speedup": geometric_mean(speedups),
        "strict_reduction": strict_reduction,
        "eligible": summary["status"] == "PASS" and strict_reduction,
        "run_dir": str(run_dir),
        "manifest": str(manifest_path),
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--candidate",
        action="append",
        nargs=3,
        metavar=("LABEL", "RUN_DIR", "PAIRING_MANIFEST"),
        required=True,
    )
    parser.add_argument("--output-csv", type=Path, required=True)
    parser.add_argument("--output-json", type=Path, required=True)
    arguments = parser.parse_args()

    candidates = [summarize_candidate(*parse_candidate(values)) for values in arguments.candidate]
    eligible = [candidate for candidate in candidates if candidate["eligible"]]
    if not eligible:
        raise SystemExit("no eligible granularity candidate")

    storage_values = [float(candidate["storage_overhead_fraction"]) for candidate in eligible]
    reduction_values = [float(candidate["mean_decryption_reduction"]) for candidate in eligible]
    speedup_values = [float(candidate["geomean_selective_speedup"]) for candidate in eligible]
    for candidate in candidates:
        if not candidate["eligible"]:
            candidate["storage_score"] = 0.0
            candidate["reduction_score"] = 0.0
            candidate["speedup_score"] = 0.0
            candidate["balance_score"] = 0.0
            continue
        candidate["storage_score"] = normalized_benefit(
            float(candidate["storage_overhead_fraction"]), storage_values, True
        )
        candidate["reduction_score"] = normalized_benefit(
            float(candidate["mean_decryption_reduction"]), reduction_values, False
        )
        candidate["speedup_score"] = normalized_benefit(
            float(candidate["geomean_selective_speedup"]), speedup_values, False
        )
        candidate["balance_score"] = statistics.fmean(
            (
                candidate["storage_score"],
                candidate["reduction_score"],
                candidate["speedup_score"],
            )
        )

    selected = max(
        eligible,
        key=lambda candidate: (
            candidate["balance_score"],
            -candidate["storage_overhead_fraction"],
            candidate["mean_decryption_reduction"],
        ),
    )
    for candidate in candidates:
        candidate["selected_default"] = candidate is selected

    arguments.output_csv.parent.mkdir(parents=True, exist_ok=True)
    with arguments.output_csv.open("w", encoding="utf-8", newline="") as output:
        fields = [
            "result_class",
            "granularity_label",
            "segment_logical_positions",
            "segment_granularity",
            "validation_status",
            "query_count",
            "source_bytes",
            "target_bytes",
            "storage_ratio",
            "storage_overhead_fraction",
            "mean_decryption_reduction",
            "maximum_decryption_reduction",
            "geomean_selective_speedup",
            "strict_reduction",
            "eligible",
            "storage_score",
            "reduction_score",
            "speedup_score",
            "balance_score",
            "selected_default",
            "run_dir",
            "manifest",
        ]
        writer = csv.DictWriter(output, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(candidates)

    arguments.output_json.write_text(
        json.dumps(
            {
                "schema_version": "CCDB-SEGMENT-GRANULARITY-TUNING-1",
                "result_class": "TUNING",
                "selection_rule": "equal_weight_normalized_storage_reduction_speedup_balance",
                "selected_default": selected["granularity_label"],
                "selected_segment_logical_positions": selected["segment_logical_positions"],
                "candidates": candidates,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    print(
        "SEGMENT_GRANULARITY_TUNING_PASS "
        f"selected={selected['granularity_label']} "
        f"logical_positions={selected['segment_logical_positions']}"
    )


if __name__ == "__main__":
    main()
