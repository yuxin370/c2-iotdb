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

"""Join query-local server JSONL with persistent-JDBC samples and enforce P0 gates."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import random
import statistics
from collections import defaultdict
from pathlib import Path
from typing import Any


PLAIN_VARIANT = "PLAIN_COMPRESSED"
SECURE_VARIANT = "WHOLE_PAGE_AEAD"
SECURITY_ZERO_FIELDS = (
    "ciphertext_payload_bytes_read",
    "ciphertext_bytes_authenticated",
    "aad_bytes_authenticated",
    "plaintext_bytes_decrypted",
    "authentication_tag_count",
    "aead_success_count",
    "aead_failure_count",
    "directory_aead_success_count",
    "directory_aead_failure_count",
    "directory_aead_cache_hit_count",
    "directory_ciphertext_bytes_authenticated",
    "directory_aad_bytes_authenticated",
    "directory_plaintext_bytes_decrypted",
    "directory_aead_ns",
    "payload_aead_success_count",
    "payload_aead_failure_count",
    "payload_ciphertext_bytes_authenticated",
    "payload_aad_bytes_authenticated",
    "payload_plaintext_bytes_decrypted",
    "payload_aead_ns",
    "authenticated_index_lookup_count",
    "index_authentication_success_count",
    "index_authentication_failure_count",
    "aead_ns",
    "key_derivation_ns",
)
SCALAR_FIELDS = (
    "server_query_id",
    "client_session_id",
    "query_status",
    "server_execution_ns",
    "chunks_considered",
    "chunks_selected",
    "unique_chunk_read_count",
    "duplicate_chunk_read_count",
    "chunk_cache_lookup_count",
    "chunk_cache_hit_count",
    "chunk_cache_miss_count",
    "chunk_cache_bytes_returned",
    "pages_considered",
    "pages_selected",
    "page_reader_open_count",
    "crypto_units_considered",
    "crypto_units_selected",
    "segments_considered",
    "segments_selected",
    "ciphertext_payload_bytes_read",
    "bytes_read",
    "ciphertext_bytes_authenticated",
    "aad_bytes_authenticated",
    "plaintext_bytes_decrypted",
    "authentication_tag_count",
    "aead_success_count",
    "aead_failure_count",
    "directory_aead_success_count",
    "directory_aead_failure_count",
    "directory_aead_cache_hit_count",
    "directory_ciphertext_bytes_authenticated",
    "directory_aad_bytes_authenticated",
    "directory_plaintext_bytes_decrypted",
    "directory_aead_ns",
    "payload_aead_success_count",
    "payload_aead_failure_count",
    "payload_ciphertext_bytes_authenticated",
    "payload_aad_bytes_authenticated",
    "payload_plaintext_bytes_decrypted",
    "payload_aead_ns",
    "outer_compressed_bytes",
    "outer_decompressed_bytes",
    "lightweight_decoded_bytes",
    "compcolumn_bytes",
    "peak_plaintext_buffer_bytes",
    "authenticated_index_lookup_ns",
    "authenticated_index_lookup_count",
    "index_authentication_success_count",
    "index_authentication_failure_count",
    "key_derivation_ns",
    "aead_ns",
    "outer_decompression_ns",
    "lightweight_decode_ns",
    "compcolumn_construction_ns",
    "compressed_operator_time_ns",
    "direct_operator_count",
    "partial_operator_count",
    "scalar_fallback_count",
    "materialized_operator_count",
    "materialized_rows",
    "materialized_bytes",
)
# This is a query-input contract, not the global encoding/operator capability matrix. The frozen
# series selected by these six queries are RLE encoded; requiring an unrelated encoding here would
# reward fabricated telemetry rather than prove the path actually exercised by the query.
REQUIRED_DIRECT_MODES = {
    "Q1": {
        ("Filter", "RLE"),
        ("Expression", "RLE"),
        ("Aggregation", "RLE"),
    },
    "Q2": {("Aggregation", "RLE"), ("Window", "RLE")},
    "Q3": {("Aggregation", "RLE")},
    "Q8": {("Aggregation", "RLE"), ("Window", "RLE")},
    "QT2": {
        ("Filter", "RLE"),
        ("Aggregation", "RLE"),
    },
    "QT3": {
        ("Filter", "RLE"),
        ("Expression", "RLE"),
        ("Aggregation", "RLE"),
    },
}


class EvidenceError(RuntimeError):
    """Raised when an experimental hard gate is not satisfied."""


def load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        raise EvidenceError(f"missing telemetry file: {path}")
    records: list[dict[str, Any]] = []
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            value = json.loads(line)
        except json.JSONDecodeError as error:
            raise EvidenceError(f"invalid JSONL at {path}:{line_number}: {error}") from error
        if value.get("schema_version") not in {
            "CCDB-QUERY-TELEMETRY-1",
            "CCDB-QUERY-TELEMETRY-2",
            "CCDB-QUERY-TELEMETRY-3",
            "CCDB-QUERY-TELEMETRY-4",
        }:
            raise EvidenceError(f"unexpected telemetry schema at {path}:{line_number}")
        records.append(value)
    return records


def load_csv(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8", newline="") as source:
        return list(csv.DictReader(source))


def check_operator_contract(record: dict[str, Any], failures: list[str], sample: str) -> None:
    modes = record.get("operator_modes", [])
    if not modes:
        failures.append(f"{sample}: no encoded operator modes were recorded")
        return
    for entry in modes:
        encoding = entry.get("encoding")
        operator = entry.get("operatorType")
        mode = entry.get("mode")
        if mode == "MATERIALIZED":
            failures.append(f"{sample}: {operator}:{encoding} was MATERIALIZED")
        if encoding in {"RLE", "DICTIONARY"} and operator in {
            "Filter",
            "Aggregation",
            "Expression",
            "Window",
        } and mode != "DIRECT":
            failures.append(f"{sample}: expected {operator}:{encoding}:DIRECT, observed {mode}")
        if encoding == "TS_2DIFF" and operator in {"Aggregation", "Window"} and mode != "DIRECT":
            failures.append(f"{sample}: expected {operator}:TS_2DIFF:DIRECT, observed {mode}")
        if encoding == "TS_2DIFF" and operator == "Expression" and mode not in {"DIRECT", "PARTIAL"}:
            failures.append(f"{sample}: TS_2DIFF expression exceeded its fallback contract: {mode}")


def check_required_operator_modes(
    record: dict[str, Any], query_id: str, failures: list[str], sample: str
) -> None:
    required = REQUIRED_DIRECT_MODES.get(query_id, set())
    observed = {
        (str(entry.get("operatorType")), str(entry.get("encoding")))
        for entry in record.get("operator_modes", [])
        if entry.get("mode") == "DIRECT"
    }
    for operator, encoding in sorted(required - observed):
        failures.append(f"{sample}: required {operator}:{encoding}:DIRECT was not recorded")


def coefficient_of_variation(values: list[int]) -> float:
    if len(values) < 2:
        return 0.0
    mean = statistics.fmean(values)
    return statistics.stdev(values) / mean if mean else math.nan


def median_absolute_deviation_ratio(values: list[int]) -> float:
    median = statistics.median(values)
    if median == 0:
        return math.nan
    return statistics.median(abs(value - median) for value in values) / median


def percentile(values: list[int], fraction: float) -> float:
    ordered = sorted(values)
    position = fraction * (len(ordered) - 1)
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return float(ordered[lower])
    return ordered[lower] + (ordered[upper] - ordered[lower]) * (position - lower)


def bootstrap_median_interval(values: list[float], seed_text: str) -> tuple[float, float]:
    generator = random.Random(
        int.from_bytes(hashlib.sha256(seed_text.encode("utf-8")).digest()[:8], "big")
    )
    medians = []
    for _ in range(10_000):
        draw = [values[generator.randrange(len(values))] for _ in values]
        medians.append(statistics.median(draw))
    return percentile(medians, 0.025), percentile(medians, 0.975)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--client-dir", type=Path, required=True)
    parser.add_argument("--plain-jsonl", type=Path, required=True)
    parser.add_argument("--secure-jsonl", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    arguments = parser.parse_args()

    client_summary = load_json(arguments.client_dir / "summary.json")
    warmups = int(client_summary["warmups"])
    measurements = int(client_summary["measurements"])
    expected_per_query = 1 + warmups + measurements
    measurement_rows = load_csv(arguments.client_dir / "measurements.csv")
    correctness_rows = load_csv(arguments.client_dir / "correctness.csv")
    failures = [
        f"correctness failed for {row['query_id']}:{row['variant']}"
        for row in correctness_rows
        if row["status"] != "PASS"
    ]

    telemetry = load_jsonl(arguments.plain_jsonl) + load_jsonl(arguments.secure_jsonl)
    by_key: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for record in telemetry:
        by_key[(record.get("variant", ""), record.get("query_fingerprint", ""))].append(record)

    client_by_key: dict[tuple[str, str], list[dict[str, str]]] = defaultdict(list)
    for row in measurement_rows:
        client_by_key[(row["variant"], row["query_fingerprint"])].append(row)

    merged: list[dict[str, Any]] = []
    benchmark_run_ids: set[str] = set()
    for key, client_samples in sorted(client_by_key.items()):
        variant, fingerprint = key
        records = by_key.get(key, [])
        if len(records) != expected_per_query:
            failures.append(
                f"{variant}:{fingerprint}: expected {expected_per_query} server records "
                f"(correctness+warmup+measurement), observed {len(records)}"
            )
            continue
        measured_records = records[-measurements:]
        client_samples.sort(key=lambda row: int(row["pair_index"]))
        if len(client_samples) != measurements:
            failures.append(
                f"{variant}:{fingerprint}: expected {measurements} client samples, "
                f"observed {len(client_samples)}"
            )
            continue
        for client, record in zip(client_samples, measured_records, strict=True):
            sample = f"{client['query_id']}:{variant}:pair-{client['pair_index']}"
            benchmark_run_ids.add(str(record.get("benchmark_run_id", "")))
            if record.get("query_status") != "SUCCESS":
                failures.append(f"{sample}: query status was {record.get('query_status')}")
            if variant == PLAIN_VARIANT:
                for field in SECURITY_ZERO_FIELDS:
                    if int(record.get(field, 0)) != 0:
                        failures.append(f"{sample}: plain invariant {field}=0 was violated")
            elif variant == SECURE_VARIANT:
                if int(record.get("aead_success_count", 0)) <= 0:
                    failures.append(f"{sample}: secure query did not authenticate any unit")
                if int(record.get("plaintext_bytes_decrypted", 0)) <= 0:
                    failures.append(f"{sample}: secure query did not decrypt any payload")
                if int(record.get("aead_failure_count", 0)) != 0:
                    failures.append(f"{sample}: secure query recorded an AEAD failure")
            else:
                failures.append(f"{sample}: unsupported P0 variant")
            check_operator_contract(record, failures, sample)
            check_required_operator_modes(record, client["query_id"], failures, sample)

            row: dict[str, Any] = dict(client)
            row["server_execution_time_ns"] = record["server_execution_ns"]
            row["server_time_source"] = "DATANODE_QUERY_EXECUTION"
            for field in SCALAR_FIELDS:
                row[field] = record.get(field, "")
            row["operator_modes_json"] = json.dumps(
                record.get("operator_modes", []), sort_keys=True, separators=(",", ":")
            )
            merged.append(row)

    if len(benchmark_run_ids) != 1 or "" in benchmark_run_ids:
        failures.append(f"expected one non-empty benchmark_run_id, observed {sorted(benchmark_run_ids)}")

    arguments.output_dir.mkdir(parents=True, exist_ok=False)
    merged_path = arguments.output_dir / "query-telemetry.csv"
    if merged:
        with merged_path.open("w", encoding="utf-8", newline="") as target:
            writer = csv.DictWriter(target, fieldnames=list(merged[0]))
            writer.writeheader()
            writer.writerows(merged)

    grouped: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in merged:
        grouped[(str(row["query_id"]), str(row["variant"]))].append(row)
    summaries: list[dict[str, Any]] = []
    noise_failures: list[str] = []
    for (query_id, variant), rows in sorted(grouped.items()):
        client_values = [int(row["client_latency_ns"]) for row in rows]
        server_values = [int(row["server_execution_ns"]) for row in rows]
        client_cv = coefficient_of_variation(client_values)
        server_cv = coefficient_of_variation(server_values)
        client_mad = median_absolute_deviation_ratio(client_values)
        server_mad = median_absolute_deviation_ratio(server_values)
        if measurements >= 10 and server_cv > 0.10 and server_mad > 0.10:
            noise_failures.append(
                f"{query_id}:{variant}: server CV and MAD/median both exceeded 10%"
            )
        summaries.append(
            {
                "query_id": query_id,
                "variant": variant,
                "sample_count": len(rows),
                "mean_client_latency_ns": statistics.fmean(client_values),
                "mean_server_execution_ns": statistics.fmean(server_values),
                "median_client_latency_ns": statistics.median(client_values),
                "median_server_execution_ns": statistics.median(server_values),
                "p95_client_latency_ns": percentile(client_values, 0.95),
                "p95_server_execution_ns": percentile(server_values, 0.95),
                "client_cv": client_cv,
                "server_cv": server_cv,
                "client_mad_over_median": client_mad,
                "server_mad_over_median": server_mad,
                "median_plaintext_bytes_decrypted": statistics.median(
                    int(row["plaintext_bytes_decrypted"]) for row in rows
                ),
                "median_materialized_bytes": statistics.median(
                    int(row["materialized_bytes"]) for row in rows
                ),
            }
        )

    comparisons: list[dict[str, Any]] = []
    for query_id in sorted({str(row["query_id"]) for row in merged}):
        query_rows = [row for row in merged if row["query_id"] == query_id]
        by_pair: dict[int, dict[str, dict[str, Any]]] = defaultdict(dict)
        for row in query_rows:
            by_pair[int(row["pair_index"])][str(row["variant"])] = row
        ratios = [
            int(pair[SECURE_VARIANT]["server_execution_ns"])
            / int(pair[PLAIN_VARIANT]["server_execution_ns"])
            for _, pair in sorted(by_pair.items())
        ]
        comparison: dict[str, Any] = {
            "query_id": query_id,
            "sample_count": len(ratios),
            "median_paired_server_ratio_secure_to_plain": statistics.median(ratios),
            "first_execution_counts": {
                variant: sum(
                    row["execution_order"] == "0"
                    for row in query_rows
                    if row["variant"] == variant
                )
                for variant in (PLAIN_VARIANT, SECURE_VARIANT)
            },
        }
        if measurements >= 10:
            low, high = bootstrap_median_interval(ratios, query_id)
            comparison["paired_server_ratio_bootstrap_95_ci_low"] = low
            comparison["paired_server_ratio_bootstrap_95_ci_high"] = high
        comparisons.append(comparison)

    hard_gate_failures = list(failures)
    failures.extend(noise_failures)

    result = {
        "schema_version": "CCDB-SAME-VERSION-TELEMETRY-GATE-1",
        "status": "PASS" if not failures else "FAIL",
        "statistics_status": (
            "DIAGNOSTIC_ONLY"
            if measurements < 10
            else "PREFLIGHT_ONLY" if measurements < 30 else "REPORTABLE"
        ),
        "benchmark_run_id": next(iter(benchmark_run_ids), ""),
        "warmups": warmups,
        "measurements": measurements,
        "expected_server_records_per_query_variant": expected_per_query,
        "merged_measurement_count": len(merged),
        "hard_gate_status": "PASS" if not hard_gate_failures else "FAIL",
        "hard_gate_failures": hard_gate_failures,
        "noise_gate_status": "PASS" if not noise_failures else "FAIL",
        "noise_gate_failures": noise_failures,
        "all_failures": failures,
        "summaries": summaries,
        "comparisons": comparisons,
    }
    (arguments.output_dir / "telemetry-summary.json").write_text(
        json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    if failures:
        raise SystemExit(
            f"SAME_VERSION_TELEMETRY_FAIL failures={len(failures)} "
            f"output={arguments.output_dir}"
        )
    print(
        f"SAME_VERSION_TELEMETRY_PASS samples={len(merged)} output={arguments.output_dir}"
    )


if __name__ == "__main__":
    main()
