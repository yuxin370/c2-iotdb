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

"""Validate the formal Whole-Page/Segment-All/Segment-Selective RLE sweep."""

from __future__ import annotations

import argparse
import base64
import csv
import json
import math
import statistics
from collections import defaultdict
from pathlib import Path
from typing import Any

from validate_same_version_telemetry import (
    SCALAR_FIELDS,
    check_operator_contract,
    coefficient_of_variation,
    load_csv,
    load_json,
    load_jsonl,
    median_absolute_deviation_ratio,
    percentile,
)


WHOLE = "WHOLE_PAGE_AEAD"
ALL = "SEGMENT_AEAD_ALL"
SELECTIVE = "SEGMENT_AEAD_SELECTIVE"
BLOCKS = (
    ("A-whole", WHOLE),
    ("B-all", ALL),
    ("C-selective", SELECTIVE),
    ("D-selective", SELECTIVE),
    ("E-all", ALL),
    ("F-whole", WHOLE),
)
PAIRED_BLOCKS = {
    WHOLE: ("A-whole", "F-whole"),
    ALL: ("B-all", "E-all"),
    SELECTIVE: ("C-selective", "D-selective"),
}
STABLE_FIELDS = (
    "pages_selected",
    "segments_considered",
    "segments_selected",
    "ciphertext_payload_bytes_read",
    "payload_ciphertext_bytes_authenticated",
    "payload_plaintext_bytes_decrypted",
    "payload_aead_success_count",
    "direct_operator_count",
)
ZERO_FIELDS = (
    "chunk_cache_lookup_count",
    "chunk_cache_hit_count",
    "chunk_cache_miss_count",
    "chunk_cache_bytes_returned",
    "aead_failure_count",
    "directory_aead_failure_count",
    "payload_aead_failure_count",
    "index_authentication_failure_count",
    "partial_operator_count",
    "scalar_fallback_count",
    "materialized_operator_count",
    "materialized_bytes",
)
FLOAT_JDBC_TYPES = {2, 3, 6, 7, 8}
FLOAT_ABSOLUTE_TOLERANCE = 1e-9
FLOAT_RELATIVE_TOLERANCE = 1e-9


def write_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    if not rows:
        return
    with path.open("w", encoding="utf-8", newline="") as output:
        writer = csv.DictWriter(output, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def relative_median_drift(first: list[int], second: list[int]) -> float:
    first_median = statistics.median(first)
    second_median = statistics.median(second)
    midpoint = (first_median + second_median) / 2
    return abs(first_median - second_median) / midpoint if midpoint else 0.0


def reduction(selected: float, complete: float) -> float:
    if complete <= 0 or selected < 0 or selected > complete:
        raise ValueError(f"invalid reduction operands selected={selected} complete={complete}")
    return 1 - selected / complete


def published_result_class(
    protocol_result_class: str,
    hard_failures: list[str],
    noise_failures: list[str],
    *,
    allow_mechanism_only: bool = False,
) -> str:
    """Return the class that downstream paper tooling is allowed to publish."""
    if hard_failures:
        return "INVALID_HARD_GATE"
    if noise_failures:
        if allow_mechanism_only and protocol_result_class == "FORMAL":
            return "FORMAL_MECHANISM_ONLY"
        return "DIAGNOSTIC_NOISE_FAILED"
    return protocol_result_class


def query_fractions(path: Path) -> dict[str, float]:
    document = load_json(path)
    return {
        str(query["id"]): float(query["selection_fraction"])
        for query in document["synthetic_queries"]
        if "selection_fraction" in query
    }


def decode_preview(encoded: str) -> dict[str, Any] | None:
    if not encoded:
        return None
    try:
        document = json.loads(base64.b64decode(encoded).decode("utf-8"))
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    return document if isinstance(document, dict) and document.get("complete") is True else None


def compare_correctness_records(
    query_id: str, records: list[dict[str, str]]
) -> tuple[dict[str, Any], str | None]:
    row_counts = {int(record["row_count"]) for record in records}
    hashes = {record["result_sha256"] for record in records}
    result: dict[str, Any] = {
        "query_id": query_id,
        "sample_count": len(records),
        "row_count": next(iter(row_counts)) if len(row_counts) == 1 else "",
        "comparison_mode": "EXACT_SHA256" if len(hashes) == 1 else "",
        "max_absolute_error": 0.0,
        "max_relative_error": 0.0,
        "status": "PASS",
    }
    if len(row_counts) != 1:
        result["status"] = "FAIL"
        return result, f"{query_id}: row counts differ across modes"
    if len(hashes) == 1:
        return result, None

    previews = [decode_preview(record.get("result_preview_base64", "")) for record in records]
    if any(preview is None for preview in previews):
        result["status"] = "FAIL"
        return result, f"{query_id}: hashes differ and a complete result preview is unavailable"
    reference = previews[0]
    assert reference is not None
    reference_columns = reference.get("columns")
    reference_rows = reference.get("rows")
    if not isinstance(reference_columns, list) or not isinstance(reference_rows, list):
        result["status"] = "FAIL"
        return result, f"{query_id}: malformed correctness preview"

    max_absolute = 0.0
    max_relative = 0.0
    for preview in previews[1:]:
        assert preview is not None
        if preview.get("columns") != reference_columns:
            result["status"] = "FAIL"
            return result, f"{query_id}: result column metadata differs across modes"
        rows = preview.get("rows")
        if not isinstance(rows, list) or len(rows) != len(reference_rows):
            result["status"] = "FAIL"
            return result, f"{query_id}: preview row shapes differ across modes"
        for row_index, (expected_row, actual_row) in enumerate(
            zip(reference_rows, rows, strict=True)
        ):
            if not isinstance(expected_row, list) or not isinstance(actual_row, list):
                result["status"] = "FAIL"
                return result, f"{query_id}: malformed preview row {row_index}"
            if len(expected_row) != len(reference_columns) or len(actual_row) != len(reference_columns):
                result["status"] = "FAIL"
                return result, f"{query_id}: preview column count differs at row {row_index}"
            for column_index, (expected, actual) in enumerate(
                zip(expected_row, actual_row, strict=True)
            ):
                jdbc_type = int(reference_columns[column_index]["jdbc_type"])
                if expected == actual:
                    continue
                if expected is None or actual is None or jdbc_type not in FLOAT_JDBC_TYPES:
                    result["status"] = "FAIL"
                    return (
                        result,
                        f"{query_id}: exact value mismatch at row {row_index} column {column_index}",
                    )
                try:
                    expected_number = float(expected)
                    actual_number = float(actual)
                except (TypeError, ValueError):
                    result["status"] = "FAIL"
                    return result, f"{query_id}: non-numeric floating result value"
                absolute_error = abs(expected_number - actual_number)
                scale = max(abs(expected_number), abs(actual_number))
                relative_error = absolute_error / scale if scale else 0.0
                max_absolute = max(max_absolute, absolute_error)
                max_relative = max(max_relative, relative_error)
                if not math.isclose(
                    expected_number,
                    actual_number,
                    rel_tol=FLOAT_RELATIVE_TOLERANCE,
                    abs_tol=FLOAT_ABSOLUTE_TOLERANCE,
                ):
                    result["status"] = "FAIL"
                    result["max_absolute_error"] = max_absolute
                    result["max_relative_error"] = max_relative
                    return result, f"{query_id}: floating result exceeds fixed tolerance"
    result["comparison_mode"] = "NUMERIC_FIXED_TOLERANCE"
    result["max_absolute_error"] = max_absolute
    result["max_relative_error"] = max_relative
    return result, None


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--run-dir", type=Path, required=True)
    parser.add_argument("--query-catalog", type=Path, required=True)
    parser.add_argument("--segment-logical-positions", type=int, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    arguments = parser.parse_args()

    catalog_fractions = query_fractions(arguments.query_catalog)
    hard_failures: list[str] = []
    noise_failures: list[str] = []
    samples: list[dict[str, Any]] = []
    correctness: dict[str, list[dict[str, str]]] = defaultdict(list)
    block_times: dict[tuple[str, str], list[int]] = defaultdict(list)
    protocols: set[tuple[int, int]] = set()

    for block, variant in BLOCKS:
        root = arguments.run_dir / "blocks" / block
        client = root / "client"
        client_summary = load_json(client / "summary.json")
        warmups = int(client_summary["warmups"])
        measurements = int(client_summary["measurements"])
        protocols.add((warmups, measurements))
        expected = 1 + warmups + measurements
        telemetry = load_jsonl(root / "server-telemetry.jsonl")
        client_rows = load_csv(client / "measurements.csv")
        for row in load_csv(client / "correctness.csv"):
            if row["status"] != "PASS":
                hard_failures.append(f"{block}:{row['query_id']}: correctness failed")
            correctness[row["query_id"]].append(row)

        by_fingerprint: dict[str, list[dict[str, str]]] = defaultdict(list)
        for row in client_rows:
            if row["variant"] != variant:
                hard_failures.append(f"{block}: client variant mismatch")
            by_fingerprint[row["query_fingerprint"]].append(row)

        for fingerprint, measured_clients in sorted(by_fingerprint.items()):
            query_id = measured_clients[0]["query_id"]
            matching = [
                row
                for row in telemetry
                if row.get("variant") == variant
                and row.get("query_fingerprint") == fingerprint
            ]
            if len(matching) != expected:
                hard_failures.append(
                    f"{block}:{query_id}: expected {expected} telemetry rows, got {len(matching)}"
                )
                continue
            measured_server = matching[-measurements:]
            measured_clients.sort(key=lambda row: int(row["pair_index"]))
            if len(measured_clients) != measurements:
                hard_failures.append(f"{block}:{query_id}: client measurement count mismatch")
                continue
            for field in STABLE_FIELDS:
                values = {int(row.get(field, 0)) for row in measured_server}
                if len(values) != 1:
                    hard_failures.append(
                        f"{block}:{query_id}: unstable {field}: {sorted(values)}"
                    )

            for client_row, server_row in zip(measured_clients, measured_server, strict=True):
                label = f"{block}:{query_id}:sample-{client_row['pair_index']}"
                if server_row.get("schema_version") != "CCDB-QUERY-TELEMETRY-4":
                    hard_failures.append(f"{label}: telemetry schema 4 required")
                if server_row.get("query_status") != "SUCCESS":
                    hard_failures.append(f"{label}: query failed")
                for field in ZERO_FIELDS:
                    if int(server_row.get(field, 0)) != 0:
                        hard_failures.append(f"{label}: {field} must be zero")
                directory = int(server_row.get("directory_aead_success_count", 0))
                cache_hits = int(server_row.get("directory_aead_cache_hit_count", 0))
                payload = int(server_row.get("payload_aead_success_count", 0))
                total = int(server_row.get("aead_success_count", 0))
                if directory + cache_hits <= 0 or payload <= 0 or directory + payload != total:
                    hard_failures.append(f"{label}: invalid directory/payload AEAD accounting")
                if int(server_row.get("authenticated_index_lookup_count", 0)) <= 0:
                    hard_failures.append(f"{label}: authenticated index was not used")
                if int(server_row.get("index_authentication_success_count", 0)) <= 0:
                    hard_failures.append(f"{label}: authenticated index was not verified")
                if variant in {ALL, SELECTIVE}:
                    considered = int(server_row.get("segments_considered", 0))
                    selected = int(server_row.get("segments_selected", 0))
                    if considered <= 0 or selected > considered:
                        hard_failures.append(f"{label}: invalid segment selection")
                    if variant == ALL and selected != considered:
                        hard_failures.append(f"{label}: Segment-All pruned a segment")
                check_operator_contract(server_row, hard_failures, label)
                if not any(
                    entry.get("operatorType") == "Aggregation"
                    and entry.get("encoding") == "RLE"
                    and entry.get("mode") == "DIRECT"
                    for entry in server_row.get("operator_modes", [])
                ):
                    hard_failures.append(f"{label}: Aggregation:RLE:DIRECT missing")

                sample: dict[str, Any] = {
                    "result_class": "FORMAL",
                    "block_id": block,
                    "query_id": query_id,
                    "selection_fraction": catalog_fractions.get(query_id, ""),
                    "variant": variant,
                    "pair_index": int(client_row["pair_index"]),
                    "client_latency_ns": int(client_row["client_latency_ns"]),
                    "server_execution_ns": int(server_row["server_execution_ns"]),
                    "result_row_count": int(client_row["row_count"]),
                }
                for field in SCALAR_FIELDS:
                    sample[field] = server_row.get(field, 0)
                samples.append(sample)
                block_times[(block, query_id)].append(int(server_row["server_execution_ns"]))

    if len(protocols) != 1:
        hard_failures.append(f"blocks used different protocols: {sorted(protocols)}")
    result_class = "FORMAL" if protocols == {(5, 5)} else "DIAGNOSTIC"
    for sample in samples:
        sample["result_class"] = result_class
    fractions: dict[str, float] = {}
    correctness_comparisons: list[dict[str, Any]] = []
    for query_id, records in sorted(correctness.items()):
        if query_id not in catalog_fractions:
            hard_failures.append(f"{query_id}: selection fraction is missing from query catalog")
            continue
        fractions[query_id] = catalog_fractions[query_id]
        comparison, failure = compare_correctness_records(query_id, records)
        correctness_comparisons.append(comparison)
        if failure is not None:
            hard_failures.append(failure)

    grouped: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for sample in samples:
        grouped[(str(sample["query_id"]), str(sample["variant"]))].append(sample)
    summaries: list[dict[str, Any]] = []
    for (query_id, variant), rows in sorted(grouped.items()):
        times = [int(row["server_execution_ns"]) for row in rows]
        cv = coefficient_of_variation(times)
        mad = median_absolute_deviation_ratio(times)
        if len(times) >= 10 and cv > 0.10 and mad > 0.10:
            noise_failures.append(f"{query_id}:{variant}: CV and MAD/median exceed 10%")
        summaries.append(
            {
                "query_id": query_id,
                "variant": variant,
                "sample_count": len(rows),
                "median_server_execution_ns": statistics.median(times),
                "p95_server_execution_ns": percentile(times, 0.95),
                "server_cv": cv,
                "server_mad_over_median": mad,
                "median_segments_considered": statistics.median(
                    int(row["segments_considered"]) for row in rows
                ),
                "median_segments_selected": statistics.median(
                    int(row["segments_selected"]) for row in rows
                ),
                "median_ciphertext_payload_bytes_read": statistics.median(
                    int(row["ciphertext_payload_bytes_read"]) for row in rows
                ),
                "median_payload_ciphertext_bytes_authenticated": statistics.median(
                    int(row["payload_ciphertext_bytes_authenticated"]) for row in rows
                ),
                "median_payload_plaintext_bytes_decrypted": statistics.median(
                    int(row["payload_plaintext_bytes_decrypted"]) for row in rows
                ),
            }
        )

    drift_rows: list[dict[str, Any]] = []
    for query_id in sorted(correctness):
        for variant, (first_block, second_block) in PAIRED_BLOCKS.items():
            first = block_times.get((first_block, query_id), [])
            second = block_times.get((second_block, query_id), [])
            if not first or not second:
                continue
            drift = relative_median_drift(first, second)
            drift_is_formal = len(first) + len(second) >= 10
            if drift_is_formal and drift > 0.05:
                noise_failures.append(f"{query_id}:{variant}: front/back drift {drift:.4f} > 0.05")
            drift_rows.append(
                {
                    "query_id": query_id,
                    "variant": variant,
                    "first_block": first_block,
                    "second_block": second_block,
                    "relative_median_drift": drift,
                    "status": (
                        "PASS"
                        if drift_is_formal and drift <= 0.05
                        else "FAIL" if drift_is_formal else "DIAGNOSTIC_ONLY"
                    ),
                }
            )

    by_key = {(row["query_id"], row["variant"]): row for row in summaries}
    comparisons: list[dict[str, Any]] = []
    strict_reduction = False
    selective_by_fraction: list[tuple[float, dict[str, Any]]] = []
    for query_id, fraction in sorted(fractions.items(), key=lambda item: item[1]):
        whole = by_key.get((query_id, WHOLE))
        complete = by_key.get((query_id, ALL))
        selected = by_key.get((query_id, SELECTIVE))
        if whole is None or complete is None or selected is None:
            hard_failures.append(f"{query_id}: missing one or more mode summaries")
            continue
        selected_decrypted = float(selected["median_payload_plaintext_bytes_decrypted"])
        complete_decrypted = float(complete["median_payload_plaintext_bytes_decrypted"])
        selected_read = float(selected["median_ciphertext_payload_bytes_read"])
        complete_read = float(complete["median_ciphertext_payload_bytes_read"])
        selected_authenticated = float(selected["median_payload_ciphertext_bytes_authenticated"])
        complete_authenticated = float(complete["median_payload_ciphertext_bytes_authenticated"])
        try:
            decrypt_reduction = reduction(selected_decrypted, complete_decrypted)
            read_reduction = reduction(selected_read, complete_read)
            auth_reduction = reduction(selected_authenticated, complete_authenticated)
        except ValueError as error:
            hard_failures.append(f"{query_id}: {error}")
            decrypt_reduction = read_reduction = auth_reduction = 0.0
        if fraction == 1.0:
            for field in (
                "median_segments_selected",
                "median_ciphertext_payload_bytes_read",
                "median_payload_ciphertext_bytes_authenticated",
                "median_payload_plaintext_bytes_decrypted",
            ):
                if selected[field] != complete[field]:
                    hard_failures.append(f"{query_id}: 100% mismatch in {field}")
        elif decrypt_reduction > 0:
            strict_reduction = True
        comparisons.append(
            {
                "result_class": result_class,
                "query_id": query_id,
                "selection_fraction": fraction,
                "whole_page_server_time_ns": whole["median_server_execution_ns"],
                "segment_all_server_time_ns": complete["median_server_execution_ns"],
                "segment_selective_server_time_ns": selected["median_server_execution_ns"],
                "segment_format_fixed_cost_ratio": float(complete["median_server_execution_ns"])
                / float(whole["median_server_execution_ns"]),
                "selective_speedup": float(complete["median_server_execution_ns"])
                / float(selected["median_server_execution_ns"]),
                "decryption_reduction": decrypt_reduction,
                "read_reduction": read_reduction,
                "authentication_reduction": auth_reduction,
                "byte_selection_amplification": (
                    selected_decrypted / complete_decrypted / fraction
                    if complete_decrypted > 0 and fraction > 0
                    else 0.0
                ),
            }
        )
        selective_by_fraction.append((fraction, selected))
    if not strict_reduction:
        hard_failures.append("no sub-100% query strictly reduced decrypted bytes")
    for (_, previous), (fraction, current) in zip(
        selective_by_fraction, selective_by_fraction[1:]
    ):
        for field in ("median_segments_selected", "median_payload_plaintext_bytes_decrypted"):
            if float(current[field]) < float(previous[field]):
                hard_failures.append(f"{fraction}: non-monotonic selective {field}")

    status = "PASS" if not hard_failures else "FAIL"
    evidence_class = published_result_class(
        result_class,
        hard_failures,
        noise_failures,
        allow_mechanism_only=True,
    )
    for sample in samples:
        sample["result_class"] = evidence_class
    for comparison in comparisons:
        comparison["result_class"] = evidence_class
        comparison["latency_result_class"] = (
            "FORMAL" if not noise_failures else "DIAGNOSTIC_NOISE_FAILED"
        )
        if evidence_class == "FORMAL_MECHANISM_ONLY":
            for field in (
                "whole_page_server_time_ns",
                "segment_all_server_time_ns",
                "segment_selective_server_time_ns",
                "segment_format_fixed_cost_ratio",
                "selective_speedup",
            ):
                comparison[field] = ""

    arguments.output_dir.mkdir(parents=True, exist_ok=False)
    write_csv(arguments.output_dir / "query-samples.csv", samples)
    write_csv(arguments.output_dir / "query-summary.csv", summaries)
    write_csv(arguments.output_dir / "block-drift.csv", drift_rows)
    write_csv(arguments.output_dir / "correctness-comparison.csv", correctness_comparisons)
    write_csv(arguments.output_dir / "paper-ready-selectivity.csv", comparisons)
    result = {
        "schema_version": "CCDB-RLE-SELECTIVITY-FORMAL-GATE-2",
        "result_class": evidence_class,
        "protocol_result_class": result_class,
        "status": status,
        "publication_scope": (
            "MECHANISM_ONLY" if evidence_class == "FORMAL_MECHANISM_ONLY" else "MECHANISM_AND_LATENCY"
        ),
        "mechanism_gate_status": "PASS" if not hard_failures else "FAIL",
        "latency_metrics_publishable": not noise_failures,
        "latency_quality_status": "PASS" if not noise_failures else "DIAGNOSTIC_FAIL",
        "hard_gate_status": "PASS" if not hard_failures else "FAIL",
        "hard_gate_failures": hard_failures,
        "noise_gate_status": "PASS" if not noise_failures else "FAIL",
        "noise_gate_failures": noise_failures,
        "query_count": len(correctness),
        "sample_count": len(samples),
        "segment_logical_positions": arguments.segment_logical_positions,
    }
    (arguments.output_dir / "paper-ready-summary.json").write_text(
        json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    if hard_failures:
        raise SystemExit(
            f"RLE_SELECTIVITY_{result_class}_FAIL hard={len(hard_failures)} "
            f"noise={len(noise_failures)}"
        )
    print(
        f"RLE_SELECTIVITY_{evidence_class}_PASS samples={len(samples)} "
        f"output={arguments.output_dir}"
    )


if __name__ == "__main__":
    main()
