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

"""Validate the single-DataNode ABBA cache-alignment diagnostic."""

from __future__ import annotations

import argparse
import csv
import json
import statistics
from collections import defaultdict
from pathlib import Path
from typing import Any

from validate_same_version_telemetry import (
    SCALAR_FIELDS,
    SECURITY_ZERO_FIELDS,
    check_operator_contract,
    check_required_operator_modes,
    coefficient_of_variation,
    load_csv,
    load_json,
    load_jsonl,
    median_absolute_deviation_ratio,
    percentile,
)


PLAIN_VARIANT = "PLAIN_COMPRESSED_CACHE_BYPASS"
SECURE_VARIANT = "WHOLE_PAGE_AEAD"
BLOCKS = (
    ("A-plain", PLAIN_VARIANT),
    ("B-secure", SECURE_VARIANT),
    ("C-secure", SECURE_VARIANT),
    ("D-plain", PLAIN_VARIANT),
)
CACHE_ZERO_FIELDS = (
    "chunk_cache_lookup_count",
    "chunk_cache_hit_count",
    "chunk_cache_miss_count",
    "chunk_cache_bytes_returned",
)
STABLE_FIELDS = (
    "pages_selected",
    "segments_considered",
    "segments_selected",
    "ciphertext_bytes_authenticated",
    "plaintext_bytes_decrypted",
    "outer_decompressed_bytes",
    "aead_success_count",
    "directory_aead_success_count",
    "payload_aead_success_count",
    "direct_operator_count",
)


def values_are_stable(records: list[dict[str, Any]], field: str) -> bool:
    return len({int(record.get(field, 0)) for record in records}) <= 1


def noise_gate_failed(values: list[int]) -> bool:
    return (
        coefficient_of_variation(values) > 0.10
        and median_absolute_deviation_ratio(values) > 0.10
    )


def relative_median_drift(first: list[int], second: list[int]) -> float:
    first_median = statistics.median(first)
    second_median = statistics.median(second)
    midpoint = (first_median + second_median) / 2
    return abs(first_median - second_median) / midpoint if midpoint else 0.0


def measured_server_records(
    telemetry: list[dict[str, Any]],
    variant: str,
    fingerprint: str,
    expected_total: int,
    measurements: int,
    failures: list[str],
    sample: str,
) -> list[dict[str, Any]]:
    matching = [
        record
        for record in telemetry
        if record.get("variant") == variant
        and record.get("query_fingerprint") == fingerprint
    ]
    if len(matching) != expected_total:
        failures.append(
            f"{sample}: expected {expected_total} telemetry records, observed {len(matching)}"
        )
        return []
    return matching[-measurements:]


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--run-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    arguments = parser.parse_args()

    hard_failures: list[str] = []
    noise_failures: list[str] = []
    merged: list[dict[str, Any]] = []
    block_summaries: list[dict[str, Any]] = []
    correctness_hashes: dict[str, set[tuple[int, str]]] = defaultdict(set)
    benchmark_run_ids: set[str] = set()
    warmups_seen: set[int] = set()
    measurements_seen: set[int] = set()

    for block_id, expected_variant in BLOCKS:
        block_dir = arguments.run_dir / "blocks" / block_id
        client_dir = block_dir / "client"
        client_summary = load_json(client_dir / "summary.json")
        warmups = int(client_summary["warmups"])
        measurements = int(client_summary["measurements"])
        warmups_seen.add(warmups)
        measurements_seen.add(measurements)
        expected_total = 1 + warmups + measurements
        telemetry = load_jsonl(block_dir / "server-telemetry.jsonl")
        measurement_rows = load_csv(client_dir / "measurements.csv")
        correctness_rows = load_csv(client_dir / "correctness.csv")

        variants = {row["variant"] for row in measurement_rows}
        if variants != {expected_variant}:
            hard_failures.append(
                f"{block_id}: expected only {expected_variant}, observed {sorted(variants)}"
            )
        for row in correctness_rows:
            if row["status"] != "PASS":
                hard_failures.append(
                    f"{block_id}:{row['query_id']}:{row['variant']}: correctness failed"
                )
            correctness_hashes[row["query_id"]].add(
                (int(row["row_count"]), row["result_sha256"])
            )

        for record in telemetry:
            if record.get("schema_version") not in {
                "CCDB-QUERY-TELEMETRY-2",
                "CCDB-QUERY-TELEMETRY-3",
                "CCDB-QUERY-TELEMETRY-4",
            }:
                hard_failures.append(
                    f"{block_id}: cache diagnostic requires telemetry schema 2, 3, or 4"
                )
        client_by_fingerprint: dict[str, list[dict[str, str]]] = defaultdict(list)
        for row in measurement_rows:
            client_by_fingerprint[row["query_fingerprint"]].append(row)

        for fingerprint, client_samples in sorted(client_by_fingerprint.items()):
            query_id = client_samples[0]["query_id"]
            sample_prefix = f"{block_id}:{query_id}:{expected_variant}"
            server_records = measured_server_records(
                telemetry,
                expected_variant,
                fingerprint,
                expected_total,
                measurements,
                hard_failures,
                sample_prefix,
            )
            if not server_records:
                continue
            client_samples.sort(key=lambda row: int(row["pair_index"]))
            if len(client_samples) != measurements:
                hard_failures.append(
                    f"{sample_prefix}: expected {measurements} client samples, "
                    f"observed {len(client_samples)}"
                )
                continue

            for field in STABLE_FIELDS:
                if not values_are_stable(server_records, field):
                    observed = sorted({int(record.get(field, 0)) for record in server_records})
                    hard_failures.append(
                        f"{sample_prefix}: unstable {field} across measurements: {observed}"
                    )

            for client, record in zip(client_samples, server_records, strict=True):
                sample = f"{sample_prefix}:sample-{client['pair_index']}"
                benchmark_run_ids.add(str(record.get("benchmark_run_id", "")))
                if record.get("query_status") != "SUCCESS":
                    hard_failures.append(
                        f"{sample}: query status was {record.get('query_status')}"
                    )
                for field in CACHE_ZERO_FIELDS:
                    if int(record.get(field, -1)) != 0:
                        hard_failures.append(
                            f"{sample}: cache-bypass invariant {field}=0 was violated"
                        )
                if int(record.get("page_reader_open_count", 0)) <= 0:
                    hard_failures.append(f"{sample}: no page reader open was recorded")
                if expected_variant == PLAIN_VARIANT:
                    for field in SECURITY_ZERO_FIELDS:
                        if int(record.get(field, 0)) != 0:
                            hard_failures.append(
                                f"{sample}: plain security invariant {field}=0 was violated"
                            )
                else:
                    if int(record.get("aead_success_count", 0)) <= 0:
                        hard_failures.append(f"{sample}: secure query authenticated no unit")
                    if int(record.get("plaintext_bytes_decrypted", 0)) <= 0:
                        hard_failures.append(f"{sample}: secure query decrypted no payload")
                    if int(record.get("aead_failure_count", 0)) != 0:
                        hard_failures.append(f"{sample}: secure query recorded an AEAD failure")
                check_operator_contract(record, hard_failures, sample)
                check_required_operator_modes(record, query_id, hard_failures, sample)

                merged_row: dict[str, Any] = {
                    "block_id": block_id,
                    **client,
                    "server_execution_time_ns": record["server_execution_ns"],
                    "server_time_source": "DATANODE_QUERY_EXECUTION",
                }
                for field in SCALAR_FIELDS:
                    merged_row[field] = record.get(field, "")
                merged_row["operator_modes_json"] = json.dumps(
                    record.get("operator_modes", []), sort_keys=True, separators=(",", ":")
                )
                merged.append(merged_row)

            server_values = [int(record["server_execution_ns"]) for record in server_records]
            block_summaries.append(
                {
                    "block_id": block_id,
                    "query_id": query_id,
                    "variant": expected_variant,
                    "sample_count": len(server_values),
                    "median_server_execution_ns": statistics.median(server_values),
                    "p95_server_execution_ns": percentile(server_values, 0.95),
                    "server_cv": coefficient_of_variation(server_values),
                    "server_mad_over_median": median_absolute_deviation_ratio(server_values),
                }
            )

    for query_id, hashes in sorted(correctness_hashes.items()):
        if len(hashes) != 1:
            hard_failures.append(
                f"{query_id}: result hashes differ across ABBA blocks: {sorted(hashes)}"
            )
    if len(warmups_seen) != 1 or len(measurements_seen) != 1:
        hard_failures.append(
            f"ABBA blocks used different protocols: warmups={sorted(warmups_seen)} "
            f"measurements={sorted(measurements_seen)}"
        )
    if len(benchmark_run_ids) != 1 or "" in benchmark_run_ids:
        hard_failures.append(
            f"expected one non-empty benchmark_run_id, observed {sorted(benchmark_run_ids)}"
        )

    grouped: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    by_block: dict[tuple[str, str], list[int]] = defaultdict(list)
    for row in merged:
        key = (str(row["query_id"]), str(row["variant"]))
        grouped[key].append(row)
        by_block[(str(row["block_id"]), str(row["query_id"]))].append(
            int(row["server_execution_ns"])
        )

    summaries: list[dict[str, Any]] = []
    for (query_id, variant), rows in sorted(grouped.items()):
        server_values = [int(row["server_execution_ns"]) for row in rows]
        cv = coefficient_of_variation(server_values)
        mad = median_absolute_deviation_ratio(server_values)
        if len(server_values) >= 10 and cv > 0.10 and mad > 0.10:
            noise_failures.append(
                f"{query_id}:{variant}: server CV and MAD/median both exceeded 10%"
            )
        summaries.append(
            {
                "query_id": query_id,
                "variant": variant,
                "sample_count": len(server_values),
                "median_server_execution_ns": statistics.median(server_values),
                "p95_server_execution_ns": percentile(server_values, 0.95),
                "server_cv": cv,
                "server_mad_over_median": mad,
                "stable_path_counts": {
                    field: len({int(row[field]) for row in rows}) == 1
                    for field in STABLE_FIELDS
                },
            }
        )

    drift: list[dict[str, Any]] = []
    for query_id in sorted(correctness_hashes):
        for first_block, second_block, variant in (
            ("A-plain", "D-plain", PLAIN_VARIANT),
            ("B-secure", "C-secure", SECURE_VARIANT),
        ):
            first = by_block.get((first_block, query_id), [])
            second = by_block.get((second_block, query_id), [])
            if not first or not second:
                continue
            relative = relative_median_drift(first, second)
            drift.append(
                {
                    "query_id": query_id,
                    "variant": variant,
                    "first_block": first_block,
                    "second_block": second_block,
                    "relative_median_drift": relative,
                    "advisory_status": "PASS" if relative <= 0.05 else "WARN",
                }
            )

    comparisons: list[dict[str, Any]] = []
    aead_relations: list[dict[str, Any]] = []
    for query_id in sorted(correctness_hashes):
        plain_rows = grouped.get((query_id, PLAIN_VARIANT), [])
        secure_rows = grouped.get((query_id, SECURE_VARIANT), [])
        if plain_rows and secure_rows:
            plain_median = statistics.median(
                int(row["server_execution_ns"]) for row in plain_rows
            )
            secure_median = statistics.median(
                int(row["server_execution_ns"]) for row in secure_rows
            )
            comparisons.append(
                {
                    "query_id": query_id,
                    "comparison_status": "DIAGNOSTIC_UNPAIRED_BLOCK_MEDIANS",
                    "secure_to_plain_server_median_ratio": secure_median / plain_median,
                }
            )
            relations = sorted(
                {
                    (
                        int(row["crypto_units_selected"]),
                        int(row["aead_success_count"]),
                    )
                    for row in secure_rows
                }
            )
            aead_relations.append(
                {
                    "query_id": query_id,
                    "observed_crypto_units_and_aead_successes": [
                        {"crypto_units_selected": units, "aead_success_count": successes}
                        for units, successes in relations
                    ],
                    "interpretation": (
                        "AEAD successes include selected page payloads and authenticated "
                        "directory opens; equality with crypto_units_selected is not required."
                    ),
                }
            )

    arguments.output_dir.mkdir(parents=True, exist_ok=False)
    if merged:
        with (arguments.output_dir / "query-telemetry.csv").open(
            "w", encoding="utf-8", newline=""
        ) as target:
            writer = csv.DictWriter(target, fieldnames=list(merged[0]))
            writer.writeheader()
            writer.writerows(merged)

    result = {
        "schema_version": "CCDB-CACHE-ALIGNED-ABBA-GATE-1",
        "status": "PASS" if not hard_failures and not noise_failures else "FAIL",
        "statistics_status": "DIAGNOSTIC_ONLY",
        "benchmark_run_id": next(iter(benchmark_run_ids), ""),
        "warmups_per_block": next(iter(warmups_seen), 0),
        "measurements_per_block": next(iter(measurements_seen), 0),
        "measurements_per_variant": next(iter(measurements_seen), 0) * 2,
        "hard_gate_status": "PASS" if not hard_failures else "FAIL",
        "hard_gate_failures": hard_failures,
        "noise_gate_status": "PASS" if not noise_failures else "FAIL",
        "noise_gate_failures": noise_failures,
        "block_drift_is_advisory": True,
        "block_summaries": block_summaries,
        "summaries": summaries,
        "block_drift": drift,
        "comparisons": comparisons,
        "aead_crypto_unit_relations": aead_relations,
    }
    (arguments.output_dir / "diagnostic-summary.json").write_text(
        json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    if result["status"] != "PASS":
        raise SystemExit(
            f"CACHE_ALIGNED_DIAGNOSTIC_FAIL hard={len(hard_failures)} "
            f"noise={len(noise_failures)} output={arguments.output_dir}"
        )
    print(f"CACHE_ALIGNED_DIAGNOSTIC_PASS samples={len(merged)} output={arguments.output_dir}")


if __name__ == "__main__":
    main()
