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

"""Validate same-file SEGMENT_AEAD_ALL/SELECTIVE ABBA runs."""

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
    check_operator_contract,
    check_required_operator_modes,
    coefficient_of_variation,
    load_csv,
    load_json,
    load_jsonl,
    median_absolute_deviation_ratio,
    percentile,
)


ALL = "SEGMENT_AEAD_ALL"
SELECTIVE = "SEGMENT_AEAD_SELECTIVE"
BLOCKS = (("A-all", ALL), ("B-selective", SELECTIVE), ("C-selective", SELECTIVE), ("D-all", ALL))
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


class ValidationError(RuntimeError):
    pass


def measured_records(
    records: list[dict[str, Any]], fingerprint: str, expected: int, measurements: int
) -> list[dict[str, Any]]:
    matching = [row for row in records if row.get("query_fingerprint") == fingerprint]
    if len(matching) != expected:
        raise ValidationError(
            f"{fingerprint}: expected {expected} query records, observed {len(matching)}"
        )
    return matching[-measurements:]


def write_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    if not rows:
        return
    with path.open("w", encoding="utf-8", newline="") as output:
        writer = csv.DictWriter(output, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def reduction(
    selected: int,
    complete: int,
    query_id: str,
    metric: str,
    failures: list[str],
) -> float:
    if complete < 0 or selected < 0:
        failures.append(f"{query_id}: negative {metric}")
        return 0.0
    if complete == 0:
        if selected != 0:
            failures.append(f"{query_id}: selective {metric} is non-zero while ALL is zero")
        return 0.0
    return 1 - selected / complete


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--run-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--enforce-noise", action="store_true")
    parser.add_argument("--expect-full-selection", action="store_true")
    parser.add_argument("--require-strict-reduction", action="store_true")
    arguments = parser.parse_args()

    failures: list[str] = []
    warnings: list[str] = []
    samples: list[dict[str, Any]] = []
    correctness: dict[str, set[tuple[int, str]]] = defaultdict(set)
    protocols: set[tuple[int, int]] = set()

    for block, variant in BLOCKS:
        root = arguments.run_dir / "blocks" / block
        client = root / "client"
        summary = load_json(client / "summary.json")
        warmups = int(summary["warmups"])
        measurements = int(summary["measurements"])
        protocols.add((warmups, measurements))
        expected = 1 + warmups + measurements
        telemetry = load_jsonl(root / "server-telemetry.jsonl")
        measurements_csv = load_csv(client / "measurements.csv")
        correctness_csv = load_csv(client / "correctness.csv")

        if {row["variant"] for row in measurements_csv} != {variant}:
            failures.append(f"{block}: client variant mismatch")
        for row in correctness_csv:
            if row["status"] != "PASS":
                failures.append(f"{block}:{row['query_id']}: correctness failed")
            correctness[row["query_id"]].add((int(row["row_count"]), row["result_sha256"]))

        by_fingerprint: dict[str, list[dict[str, str]]] = defaultdict(list)
        for row in measurements_csv:
            by_fingerprint[row["query_fingerprint"]].append(row)
        for fingerprint, client_rows in sorted(by_fingerprint.items()):
            query_id = client_rows[0]["query_id"]
            try:
                server_rows = measured_records(telemetry, fingerprint, expected, measurements)
            except ValidationError as error:
                failures.append(f"{block}:{query_id}:{error}")
                continue
            for field in STABLE_FIELDS:
                values = {int(row.get(field, 0)) for row in server_rows}
                if len(values) != 1:
                    failures.append(f"{block}:{query_id}: unstable {field}: {sorted(values)}")

            client_rows.sort(key=lambda row: int(row["pair_index"]))
            for client_row, server_row in zip(client_rows, server_rows, strict=True):
                label = f"{block}:{query_id}:sample-{client_row['pair_index']}"
                if server_row.get("schema_version") != "CCDB-QUERY-TELEMETRY-4":
                    failures.append(f"{label}: telemetry schema 4 is required")
                if server_row.get("variant") != variant:
                    failures.append(f"{label}: server variant mismatch")
                if server_row.get("query_status") != "SUCCESS":
                    failures.append(f"{label}: query did not succeed")
                considered = int(server_row.get("segments_considered", 0))
                selected = int(server_row.get("segments_selected", 0))
                if considered <= 0:
                    failures.append(f"{label}: no authenticated segment was considered")
                if variant == ALL and selected != considered:
                    failures.append(
                        f"{label}: ALL selected {selected} of {considered} segments"
                    )
                if variant == SELECTIVE and selected > considered:
                    failures.append(
                        f"{label}: SELECTIVE selected {selected} of {considered} segments"
                    )
                directory = int(server_row.get("directory_aead_success_count", 0))
                directory_cache_hits = int(
                    server_row.get("directory_aead_cache_hit_count", 0)
                )
                payload = int(server_row.get("payload_aead_success_count", 0))
                total = int(server_row.get("aead_success_count", 0))
                if (
                    directory + directory_cache_hits <= 0
                    or payload <= 0
                    or directory + payload != total
                ):
                    failures.append(
                        f"{label}: invalid split AEAD counts directory={directory} "
                        f"directory_cache_hits={directory_cache_hits} payload={payload} total={total}"
                    )
                for field in (
                    "aead_failure_count",
                    "directory_aead_failure_count",
                    "payload_aead_failure_count",
                    "index_authentication_failure_count",
                    "partial_operator_count",
                    "scalar_fallback_count",
                    "materialized_operator_count",
                    "materialized_bytes",
                ):
                    if int(server_row.get(field, 0)) != 0:
                        failures.append(f"{label}: {field} must be zero")
                if int(server_row.get("authenticated_index_lookup_count", 0)) <= 0:
                    failures.append(f"{label}: authenticated index was not used")
                if int(server_row.get("index_authentication_success_count", 0)) <= 0:
                    failures.append(f"{label}: authenticated index was not verified")
                check_operator_contract(server_row, failures, label)
                check_required_operator_modes(server_row, query_id, failures, label)

                sample = {
                    "block_id": block,
                    "query_id": query_id,
                    "variant": variant,
                    "pair_index": int(client_row["pair_index"]),
                    "client_latency_ns": int(client_row["client_latency_ns"]),
                    "result_row_count": int(client_row["row_count"]),
                    "server_execution_ns": int(server_row["server_execution_ns"]),
                }
                for field in SCALAR_FIELDS:
                    sample[field] = server_row.get(field, 0)
                samples.append(sample)

    if len(protocols) != 1:
        failures.append(f"ABBA blocks used different protocols: {sorted(protocols)}")
    for query_id, values in correctness.items():
        if len(values) != 1:
            failures.append(f"{query_id}: result hashes differ across modes/blocks: {sorted(values)}")

    grouped: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for sample in samples:
        grouped[(sample["query_id"], sample["variant"])].append(sample)
    summaries: list[dict[str, Any]] = []
    for (query_id, variant), rows in sorted(grouped.items()):
        times = [int(row["server_execution_ns"]) for row in rows]
        cv = coefficient_of_variation(times)
        mad = median_absolute_deviation_ratio(times)
        if arguments.enforce_noise and cv > 0.10 and mad > 0.10:
            failures.append(f"{query_id}:{variant}: CV and MAD/median both exceed 10%")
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
                "median_ciphertext_bytes_authenticated": statistics.median(
                    int(row["ciphertext_bytes_authenticated"]) for row in rows
                ),
                "median_plaintext_bytes_decrypted": statistics.median(
                    int(row["plaintext_bytes_decrypted"]) for row in rows
                ),
                "median_payload_ciphertext_bytes_authenticated": statistics.median(
                    int(row["payload_ciphertext_bytes_authenticated"]) for row in rows
                ),
                "median_payload_plaintext_bytes_decrypted": statistics.median(
                    int(row["payload_plaintext_bytes_decrypted"]) for row in rows
                ),
            }
        )

    summary_by_key = {(row["query_id"], row["variant"]): row for row in summaries}
    comparisons: list[dict[str, Any]] = []
    strict_reduction = False
    for query_id in sorted(correctness):
        all_row = summary_by_key.get((query_id, ALL))
        selective_row = summary_by_key.get((query_id, SELECTIVE))
        if all_row is None or selective_row is None:
            failures.append(f"{query_id}: missing ALL or SELECTIVE summary")
            continue
        all_decrypted = int(all_row["median_payload_plaintext_bytes_decrypted"])
        selective_decrypted = int(selective_row["median_payload_plaintext_bytes_decrypted"])
        if selective_decrypted > all_decrypted:
            failures.append(f"{query_id}: selective decrypted more bytes than ALL")
        strict_reduction |= selective_decrypted < all_decrypted
        if arguments.expect_full_selection:
            for field in (
                "median_segments_selected",
                "median_ciphertext_payload_bytes_read",
                "median_payload_ciphertext_bytes_authenticated",
                "median_payload_plaintext_bytes_decrypted",
            ):
                if all_row[field] != selective_row[field]:
                    failures.append(f"{query_id}: full-selection mismatch in {field}")
        comparisons.append(
            {
                "query_id": query_id,
                "all_server_time_ns": all_row["median_server_execution_ns"],
                "selective_server_time_ns": selective_row["median_server_execution_ns"],
                "selective_speedup": float(all_row["median_server_execution_ns"])
                / float(selective_row["median_server_execution_ns"]),
                "decryption_reduction": reduction(
                    selective_decrypted, all_decrypted, query_id, "decrypted bytes", failures
                ),
                "read_reduction": reduction(
                    int(selective_row["median_ciphertext_payload_bytes_read"]),
                    int(all_row["median_ciphertext_payload_bytes_read"]),
                    query_id,
                    "read bytes",
                    failures,
                ),
                "authentication_reduction": reduction(
                    int(selective_row["median_payload_ciphertext_bytes_authenticated"]),
                    int(all_row["median_payload_ciphertext_bytes_authenticated"]),
                    query_id,
                    "authenticated payload bytes",
                    failures,
                ),
            }
        )
    if arguments.require_strict_reduction and not strict_reduction:
        failures.append("no query strictly reduced decrypted bytes")

    output = arguments.output_dir
    output.mkdir(parents=True, exist_ok=False)
    write_csv(output / "samples.csv", samples)
    write_csv(output / "query-summary.csv", summaries)
    write_csv(output / "mode-comparison.csv", comparisons)
    status = "FAIL" if failures else "PASS"
    (output / "summary.json").write_text(
        json.dumps(
            {
                "schema_version": "CCDB-SEGMENTED-ABBA-SUMMARY-1",
                "status": status,
                "sample_count": len(samples),
                "query_count": len(correctness),
                "hard_failures": failures,
                "warnings": warnings,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    if failures:
        raise SystemExit("SEGMENTED_ABBA_FAIL: " + "; ".join(failures[:8]))
    print(f"SEGMENTED_ABBA_PASS samples={len(samples)} output={output}")


if __name__ == "__main__":
    main()
