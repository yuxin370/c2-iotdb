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

"""Build the final paper tables only after every formal evidence gate passes."""

from __future__ import annotations

import argparse
import csv
import json
import math
from pathlib import Path
import shutil
from typing import Any


class BundleError(RuntimeError):
    """Raised before publication when required evidence is absent or invalid."""


def load_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise BundleError(f"expected a JSON object: {path}")
    return value


def require_status(
    document: dict[str, Any],
    label: str,
    result_class: str | set[str] | None = None,
    *,
    allow_advisory_noise: bool = False,
) -> None:
    if document.get("status") != "PASS":
        raise BundleError(f"{label} status is not PASS")
    if document.get("hard_gate_status", "PASS") != "PASS":
        raise BundleError(f"{label} hard gate is not PASS")
    if not allow_advisory_noise and document.get("noise_gate_status", "PASS") != "PASS":
        raise BundleError(f"{label} noise gate is not PASS")
    expected_classes = {result_class} if isinstance(result_class, str) else result_class
    if expected_classes is not None and document.get("result_class") not in expected_classes:
        raise BundleError(
            f"{label} result class is {document.get('result_class')!r}, "
            f"expected one of {sorted(expected_classes)!r}"
        )


def read_csv(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8", newline="") as source:
        rows = list(csv.DictReader(source))
    if not rows:
        raise BundleError(f"CSV has no data rows: {path}")
    return rows


def require_csv_class(path: Path, expected: str | set[str]) -> list[dict[str, str]]:
    rows = read_csv(path)
    classes = {row.get("result_class", "") for row in rows}
    expected_classes = {expected} if isinstance(expected, str) else expected
    if len(classes) != 1 or not classes.issubset(expected_classes):
        raise BundleError(
            f"{path.name} result classes are {sorted(classes)}, "
            f"expected one of {sorted(expected_classes)}"
        )
    return rows


def geometric_mean(values: list[float]) -> float:
    if not values or any(value <= 0 for value in values):
        raise BundleError("cannot compute a geometric mean from non-positive or empty values")
    return math.exp(sum(math.log(value) for value in values) / len(values))


def query_result_rows(whole_page_summary: dict[str, Any]) -> list[dict[str, Any]]:
    summaries = whole_page_summary.get("summaries")
    comparisons = whole_page_summary.get("comparisons")
    if not isinstance(summaries, list) or not isinstance(comparisons, list):
        raise BundleError("whole-page summary lacks query summaries or comparisons")
    ratios = {
        str(row["query_id"]): float(row["secure_to_plain_server_median_ratio"])
        for row in comparisons
    }
    rows: list[dict[str, Any]] = []
    for summary in summaries:
        query_id = str(summary["query_id"])
        rows.append(
            {
                "result_class": "FROZEN_CACHE_ALIGNED_BASELINE",
                "query_id": query_id,
                "variant": summary["variant"],
                "sample_count": summary["sample_count"],
                "median_server_execution_ns": summary["median_server_execution_ns"],
                "p95_server_execution_ns": summary["p95_server_execution_ns"],
                "server_cv": summary["server_cv"],
                "server_mad_over_median": summary["server_mad_over_median"],
                "secure_to_plain_server_median_ratio": ratios.get(query_id, ""),
                "scope": "CACHE_ALIGNED_MECHANISM_COST",
            }
        )
    return rows


def evaluation_is_complete(
    selectivity: dict[str, Any], production: dict[str, Any]
) -> bool:
    """Return true only when both remaining latency scopes are formally publishable."""
    return (
        selectivity.get("result_class") == "FORMAL"
        and selectivity.get("latency_metrics_publishable", True)
        and production.get("result_class") == "FORMAL"
        and production.get("query_scope") == "FULL_QUERY_SET"
        and production.get("latency_metrics_publishable", True)
    )


def write_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8", newline="") as target:
        writer = csv.DictWriter(target, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def build(arguments: argparse.Namespace) -> dict[str, Any]:
    whole = load_json(arguments.whole_page_summary)
    selectivity = load_json(arguments.selectivity_summary)
    granularity = load_json(arguments.granularity_summary)
    codec = load_json(arguments.codec_summary)
    security = load_json(arguments.security_summary)
    production = load_json(arguments.production_summary)

    require_status(whole, "whole-page cache-aligned baseline")
    selectivity_classes = {"FORMAL", "FORMAL_MECHANISM_ONLY"}
    require_status(
        selectivity,
        "RLE selectivity",
        selectivity_classes,
        allow_advisory_noise=True,
    )
    require_status(codec, "codec coverage", "FORMAL_CORRECTNESS")
    require_status(security, "security and lifecycle", "FORMAL_CORRECTNESS")
    production_classes = {
        "FORMAL",
        "FORMAL_BOUNDED_SUBSET",
        "FORMAL_POLICY_ONLY",
        "FORMAL_BOUNDED_SUBSET_POLICY_ONLY",
    }
    production_policy_only = str(production.get("result_class", "")).endswith("_POLICY_ONLY")
    require_status(
        production,
        "production policy",
        production_classes,
        allow_advisory_noise=production_policy_only,
    )
    if granularity.get("result_class") != "TUNING" or not granularity.get("selected_default"):
        raise BundleError("granularity tuning does not identify a selected default")

    selectivity_rows = require_csv_class(arguments.selectivity_csv, selectivity_classes)
    if selectivity.get("result_class") == "FORMAL_MECHANISM_ONLY":
        forbidden_latency_fields = (
            "whole_page_server_time_ns",
            "segment_all_server_time_ns",
            "segment_selective_server_time_ns",
            "segment_format_fixed_cost_ratio",
            "selective_speedup",
        )
        for row in selectivity_rows:
            populated = [field for field in forbidden_latency_fields if row.get(field, "")]
            if populated:
                raise BundleError(
                    "mechanism-only selectivity row exposes diagnostic latency fields: "
                    f"{row.get('query_id')}: {populated}"
                )
    granularity_rows = require_csv_class(arguments.granularity_csv, "TUNING")
    codec_rows = require_csv_class(arguments.codec_csv, "FORMAL_CORRECTNESS")
    security_rows = require_csv_class(arguments.security_csv, "FORMAL_CORRECTNESS")
    production_rows = require_csv_class(arguments.production_csv, production_classes)
    if production_policy_only:
        forbidden_production_latency_fields = (
            "plain_median_server_execution_ns",
            "whole_page_median_server_execution_ns",
            "segment_selective_median_server_execution_ns",
            "whole_page_to_plain_latency_ratio",
            "segment_selective_to_plain_latency_ratio",
        )
        for row in production_rows:
            populated = [
                field for field in forbidden_production_latency_fields if row.get(field, "")
            ]
            if populated:
                raise BundleError(
                    "policy-only production row exposes diagnostic latency fields: "
                    f"{row.get('query_id')}: {populated}"
                )
    query_rows = query_result_rows(whole)
    comparison_ratios = [
        float(row["secure_to_plain_server_median_ratio"])
        for row in whole["comparisons"]
    ]

    if arguments.output_dir.exists():
        raise BundleError(f"refusing to overwrite output directory: {arguments.output_dir}")
    arguments.output_dir.mkdir(parents=True)
    write_csv(arguments.output_dir / "paper-ready-query-results.csv", query_rows)
    for source, name in (
        (arguments.selectivity_csv, "paper-ready-selectivity.csv"),
        (arguments.granularity_csv, "paper-ready-granularity.csv"),
        (arguments.codec_csv, "paper-ready-codec-coverage.csv"),
        (arguments.security_csv, "paper-ready-security-tests.csv"),
        (arguments.production_csv, "paper-ready-production-policy.csv"),
    ):
        shutil.copyfile(source, arguments.output_dir / name)

    complete = evaluation_is_complete(selectivity, production)
    remaining_evaluation_gaps: list[str] = []
    if not selectivity.get("latency_metrics_publishable", True):
        remaining_evaluation_gaps.append("RLE_SELECTIVITY_LATENCY_NOISE")
    if production.get("query_scope") != "FULL_QUERY_SET":
        remaining_evaluation_gaps.append("PRODUCTION_POLICY_BOUNDED_QUERY_SCOPE")
    if not production.get("latency_metrics_publishable", True):
        remaining_evaluation_gaps.append("PRODUCTION_POLICY_LATENCY_NOISE")

    summary = {
        "schema_version": "CCDB-FINAL-PAPER-READY-2",
        "result_class": "FORMAL_WITH_SCOPED_LATENCY",
        "status": "PASS",
        "complete": complete,
        "scoped_bundle_complete": True,
        "remaining_evaluation_gaps": remaining_evaluation_gaps,
        "whole_page_cache_aligned_geomean_ratio": geometric_mean(comparison_ratios),
        "selected_segment_logical_positions": granularity[
            "selected_segment_logical_positions"
        ],
        "selectivity_query_count": len(selectivity_rows),
        "selectivity_result_class": selectivity.get("result_class"),
        "selectivity_latency_quality_status": selectivity.get("latency_quality_status"),
        "selectivity_latency_metrics_published": selectivity.get(
            "latency_metrics_publishable", True
        ),
        "granularity_candidate_count": len(granularity_rows),
        "codec_coverage_query_count": len(codec_rows),
        "security_test_count": len(security_rows),
        "production_policy_query_count": len(production_rows),
        "production_policy_result_class": production.get("result_class"),
        "production_policy_query_scope": production.get("query_scope"),
        "production_policy_omitted_query_ids": production.get("omitted_query_ids", []),
        "production_policy_latency_quality_status": production.get("latency_quality_status"),
        "production_policy_latency_metrics_published": production.get(
            "latency_metrics_publishable", True
        ),
        "rollback_scope": security.get("rollback_scope"),
        "mechanism_cost_scope": "CACHE_ALIGNED",
        "deployment_cost_scope": "PRODUCTION_POLICY_END_TO_END",
    }
    (arguments.output_dir / "paper-ready-summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return summary


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--whole-page-summary", type=Path, required=True)
    parser.add_argument("--selectivity-summary", type=Path, required=True)
    parser.add_argument("--selectivity-csv", type=Path, required=True)
    parser.add_argument("--granularity-summary", type=Path, required=True)
    parser.add_argument("--granularity-csv", type=Path, required=True)
    parser.add_argument("--codec-summary", type=Path, required=True)
    parser.add_argument("--codec-csv", type=Path, required=True)
    parser.add_argument("--security-summary", type=Path, required=True)
    parser.add_argument("--security-csv", type=Path, required=True)
    parser.add_argument("--production-summary", type=Path, required=True)
    parser.add_argument("--production-csv", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    arguments = parser.parse_args()
    try:
        build(arguments)
    except BundleError as error:
        raise SystemExit(f"FINAL_PAPER_READY_BLOCKED: {error}") from None
    print(f"FINAL_PAPER_READY_PASS output={arguments.output_dir} files=7")


if __name__ == "__main__":
    main()
