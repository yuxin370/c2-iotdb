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

"""Validate the production-cache-policy experiment without mixing mechanism costs."""

from __future__ import annotations

import argparse
import csv
import json
import math
import statistics
from collections import defaultdict
from pathlib import Path
from typing import Any

from validate_rle_selectivity import (
    compare_correctness_records,
    published_result_class,
    relative_median_drift,
)
from validate_same_version_telemetry import (
    check_operator_contract,
    coefficient_of_variation,
    load_csv,
    load_json,
    load_jsonl,
    median_absolute_deviation_ratio,
    percentile,
)


PLAIN = "PLAIN_COMPRESSED"
WHOLE = "WHOLE_PAGE_AEAD"
SELECTIVE = "SEGMENT_AEAD_SELECTIVE"
FULL_QUERY_SET = frozenset({"Q1", "Q2", "Q3", "Q8", "QT2", "QT3"})
BLOCKS = (
    ("A-plain", PLAIN),
    ("B-whole", WHOLE),
    ("C-selective", SELECTIVE),
    ("D-selective", SELECTIVE),
    ("E-whole", WHOLE),
    ("F-plain", PLAIN),
)
PAIRED_BLOCKS = {
    PLAIN: ("A-plain", "F-plain"),
    WHOLE: ("B-whole", "E-whole"),
    SELECTIVE: ("C-selective", "D-selective"),
}
SECURITY_ZERO_FIELDS = (
    "ciphertext_bytes_authenticated",
    "aad_bytes_authenticated",
    "plaintext_bytes_decrypted",
    "authentication_tag_count",
    "aead_success_count",
    "aead_failure_count",
    "directory_aead_success_count",
    "payload_aead_success_count",
    "key_derivation_ns",
    "aead_ns",
)
EXECUTION_ZERO_FIELDS = (
    "aead_failure_count",
    "directory_aead_failure_count",
    "payload_aead_failure_count",
    "index_authentication_failure_count",
    "partial_operator_count",
    "scalar_fallback_count",
    "materialized_operator_count",
    "materialized_bytes",
)


def write_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    if not rows:
        return
    with path.open("w", encoding="utf-8", newline="") as target:
        writer = csv.DictWriter(target, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def geometric_mean(values: list[float]) -> float:
    if not values or any(value <= 0 for value in values):
        raise ValueError("geometric mean requires positive values")
    return math.exp(sum(math.log(value) for value in values) / len(values))


def production_protocol_result_class(
    protocols: set[tuple[int, int]], query_ids: set[str]
) -> str:
    if protocols != {(5, 5)}:
        return "DIAGNOSTIC"
    if query_ids == FULL_QUERY_SET:
        return "FORMAL"
    if query_ids and query_ids < FULL_QUERY_SET:
        return "FORMAL_BOUNDED_SUBSET"
    return "DIAGNOSTIC"


def production_evidence_class(
    protocol_result_class: str,
    hard_failures: list[str],
    noise_failures: list[str],
) -> str:
    if hard_failures:
        return "INVALID_HARD_GATE"
    if noise_failures:
        if protocol_result_class.startswith("FORMAL"):
            return f"{protocol_result_class}_POLICY_ONLY"
        return "DIAGNOSTIC_NOISE_FAILED"
    return protocol_result_class


def validate(run_dir: Path, output_dir: Path) -> dict[str, Any]:
    hard_failures: list[str] = []
    noise_failures: list[str] = []
    correctness: dict[str, list[dict[str, str]]] = defaultdict(list)
    measured: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    block_times: dict[tuple[str, str], list[int]] = defaultdict(list)
    protocols: set[tuple[int, int]] = set()
    plain_cache_lookups = 0

    for block, variant in BLOCKS:
        block_root = run_dir / "blocks" / block
        client_root = block_root / "client"
        summary = load_json(client_root / "summary.json")
        warmups = int(summary["warmups"])
        measurements = int(summary["measurements"])
        protocols.add((warmups, measurements))
        expected_server_samples = 1 + warmups + measurements
        telemetry = load_jsonl(block_root / "server-telemetry.jsonl")
        for row in load_csv(client_root / "correctness.csv"):
            if row.get("status") != "PASS":
                hard_failures.append(f"{block}:{row.get('query_id')}: correctness failed")
            correctness[str(row["query_id"])].append(row)

        clients_by_fingerprint: dict[str, list[dict[str, str]]] = defaultdict(list)
        for row in load_csv(client_root / "measurements.csv"):
            clients_by_fingerprint[str(row["query_fingerprint"])].append(row)

        for fingerprint, clients in clients_by_fingerprint.items():
            query_id = str(clients[0]["query_id"])
            servers = [
                row
                for row in telemetry
                if row.get("variant") == variant
                and row.get("query_fingerprint") == fingerprint
            ]
            if len(servers) != expected_server_samples:
                hard_failures.append(
                    f"{block}:{query_id}: expected {expected_server_samples} telemetry rows, "
                    f"observed {len(servers)}"
                )
                continue
            clients.sort(key=lambda row: int(row["pair_index"]))
            servers = servers[-measurements:]
            if len(clients) != measurements:
                hard_failures.append(f"{block}:{query_id}: measurement count mismatch")
                continue

            for client, server in zip(clients, servers, strict=True):
                label = f"{block}:{query_id}:sample-{client['pair_index']}"
                if server.get("schema_version") != "CCDB-QUERY-TELEMETRY-4":
                    hard_failures.append(f"{label}: telemetry schema 4 required")
                if server.get("query_status") != "SUCCESS":
                    hard_failures.append(f"{label}: server query failed")
                if int(server.get("result_row_count", -1)) != int(client["row_count"]):
                    hard_failures.append(f"{label}: server/client result row count mismatch")
                for field in EXECUTION_ZERO_FIELDS:
                    if int(server.get(field, 0)) != 0:
                        hard_failures.append(f"{label}: {field} must be zero")
                check_operator_contract(server, hard_failures, label)

                if variant == PLAIN:
                    for field in SECURITY_ZERO_FIELDS:
                        if int(server.get(field, 0)) != 0:
                            hard_failures.append(f"{label}: plain {field} must be zero")
                    plain_cache_lookups += int(server.get("chunk_cache_lookup_count", 0))
                else:
                    directory = int(server.get("directory_aead_success_count", 0))
                    directory_hits = int(server.get("directory_aead_cache_hit_count", 0))
                    payload = int(server.get("payload_aead_success_count", 0))
                    if directory + directory_hits <= 0 or payload <= 0:
                        hard_failures.append(f"{label}: secure AEAD path was not observed")
                    for field in (
                        "chunk_cache_lookup_count",
                        "chunk_cache_hit_count",
                        "chunk_cache_miss_count",
                        "chunk_cache_bytes_returned",
                    ):
                        if int(server.get(field, 0)) != 0:
                            hard_failures.append(f"{label}: secure {field} must be zero")
                    if variant == SELECTIVE:
                        if int(server.get("authenticated_index_lookup_count", 0)) <= 0:
                            hard_failures.append(f"{label}: authenticated index was not used")
                        if int(server.get("index_authentication_success_count", 0)) <= 0:
                            hard_failures.append(f"{label}: authenticated index was not verified")

                sample = {
                    "block_id": block,
                    "query_id": query_id,
                    "variant": variant,
                    "client_latency_ns": int(client["client_latency_ns"]),
                    "server_execution_ns": int(server["server_execution_ns"]),
                }
                measured[(query_id, variant)].append(sample)
                block_times[(block, query_id)].append(sample["server_execution_ns"])

    if plain_cache_lookups <= 0:
        hard_failures.append("PLAIN_COMPRESSED did not exercise the normal ChunkCache path")
    if len(protocols) != 1:
        hard_failures.append(f"production blocks used different protocols: {sorted(protocols)}")
    observed_query_ids = set(correctness)
    unexpected_query_ids = observed_query_ids - FULL_QUERY_SET
    if unexpected_query_ids:
        hard_failures.append(
            f"production query set contains unexpected IDs: {sorted(unexpected_query_ids)}"
        )
    protocol_result_class = production_protocol_result_class(protocols, observed_query_ids)

    correctness_rows: list[dict[str, Any]] = []
    for query_id, rows in sorted(correctness.items()):
        comparison, failure = compare_correctness_records(query_id, rows)
        correctness_rows.append(comparison)
        if failure:
            hard_failures.append(failure)

    summaries: dict[tuple[str, str], dict[str, Any]] = {}
    query_summary_rows: list[dict[str, Any]] = []
    for key, rows in sorted(measured.items()):
        query_id, variant = key
        server_times = [int(row["server_execution_ns"]) for row in rows]
        client_times = [int(row["client_latency_ns"]) for row in rows]
        cv = coefficient_of_variation(server_times)
        mad = median_absolute_deviation_ratio(server_times)
        if len(server_times) >= 10 and cv > 0.10 and mad > 0.10:
            noise_failures.append(f"{query_id}:{variant}: CV and MAD/median exceed 10%")
        summary = {
            "query_id": query_id,
            "variant": variant,
            "sample_count": len(rows),
            "median_server_execution_ns": statistics.median(server_times),
            "p95_server_execution_ns": percentile(server_times, 0.95),
            "median_client_latency_ns": statistics.median(client_times),
            "p95_client_latency_ns": percentile(client_times, 0.95),
            "server_cv": cv,
            "server_mad_over_median": mad,
        }
        summaries[key] = summary
        query_summary_rows.append(summary)

    drift_rows: list[dict[str, Any]] = []
    for query_id in sorted(correctness):
        for variant, (first_block, second_block) in PAIRED_BLOCKS.items():
            first = block_times.get((first_block, query_id), [])
            second = block_times.get((second_block, query_id), [])
            if not first or not second:
                continue
            drift = relative_median_drift(first, second)
            if len(first) + len(second) >= 10 and drift > 0.05:
                noise_failures.append(f"{query_id}:{variant}: front/back drift {drift:.4f} > 0.05")
            drift_rows.append(
                {
                    "query_id": query_id,
                    "variant": variant,
                    "first_block": first_block,
                    "second_block": second_block,
                    "relative_median_drift": drift,
                    "status": "PASS" if drift <= 0.05 else "FAIL",
                }
            )

    result_class = production_evidence_class(
        protocol_result_class, hard_failures, noise_failures
    )
    production_rows: list[dict[str, Any]] = []
    whole_ratios: list[float] = []
    selective_ratios: list[float] = []
    for query_id in sorted(correctness):
        plain = summaries.get((query_id, PLAIN))
        whole = summaries.get((query_id, WHOLE))
        selective = summaries.get((query_id, SELECTIVE))
        if plain is None or whole is None or selective is None:
            hard_failures.append(f"{query_id}: missing a production-policy mode")
            continue
        plain_time = float(plain["median_server_execution_ns"])
        whole_ratio = float(whole["median_server_execution_ns"]) / plain_time
        selective_ratio = float(selective["median_server_execution_ns"]) / plain_time
        whole_ratios.append(whole_ratio)
        selective_ratios.append(selective_ratio)
        production_rows.append(
            {
                "result_class": result_class,
                "query_id": query_id,
                "plain_median_server_execution_ns": plain["median_server_execution_ns"],
                "whole_page_median_server_execution_ns": whole["median_server_execution_ns"],
                "segment_selective_median_server_execution_ns": selective[
                    "median_server_execution_ns"
                ],
                "whole_page_to_plain_latency_ratio": whole_ratio,
                "segment_selective_to_plain_latency_ratio": selective_ratio,
                "scope": "PRODUCTION_POLICY_END_TO_END",
                "latency_result_class": (
                    "FORMAL" if not noise_failures else "DIAGNOSTIC_NOISE_FAILED"
                ),
            }
        )

    if hard_failures:
        result_class = "INVALID_HARD_GATE"
    for row in production_rows:
        row["result_class"] = result_class
        if result_class.endswith("_POLICY_ONLY"):
            for field in (
                "plain_median_server_execution_ns",
                "whole_page_median_server_execution_ns",
                "segment_selective_median_server_execution_ns",
                "whole_page_to_plain_latency_ratio",
                "segment_selective_to_plain_latency_ratio",
            ):
                row[field] = ""
    status = "PASS" if not hard_failures else "FAIL"
    whole_geomean = geometric_mean(whole_ratios) if whole_ratios else None
    selective_geomean = geometric_mean(selective_ratios) if selective_ratios else None
    output_dir.mkdir(parents=True, exist_ok=False)
    write_csv(output_dir / "paper-ready-production-policy.csv", production_rows)
    write_csv(output_dir / "query-summary.csv", query_summary_rows)
    write_csv(output_dir / "block-drift.csv", drift_rows)
    write_csv(output_dir / "correctness-comparison.csv", correctness_rows)
    result = {
        "schema_version": "CCDB-PRODUCTION-POLICY-GATE-2",
        "result_class": result_class,
        "protocol_result_class": protocol_result_class,
        "status": status,
        "publication_scope": (
            "POLICY_MECHANISM_ONLY"
            if result_class.endswith("_POLICY_ONLY")
            else "POLICY_AND_LATENCY"
        ),
        "policy_gate_status": "PASS" if not hard_failures else "FAIL",
        "latency_metrics_publishable": not noise_failures,
        "latency_quality_status": "PASS" if not noise_failures else "DIAGNOSTIC_FAIL",
        "hard_gate_status": "PASS" if not hard_failures else "FAIL",
        "hard_gate_failures": hard_failures,
        "noise_gate_status": "PASS" if not noise_failures else "FAIL",
        "noise_gate_failures": noise_failures,
        "query_count": len(correctness),
        "query_scope": (
            "FULL" if observed_query_ids == FULL_QUERY_SET else "BOUNDED_SUBSET"
        ),
        "included_query_ids": sorted(observed_query_ids),
        "omitted_query_ids": sorted(FULL_QUERY_SET - observed_query_ids),
        "sample_count": sum(len(rows) for rows in measured.values()),
        "plain_chunk_cache_lookup_count": plain_cache_lookups,
        "whole_page_to_plain_geomean_latency_ratio": (
            whole_geomean if not noise_failures else None
        ),
        "segment_selective_to_plain_geomean_latency_ratio": (
            selective_geomean if not noise_failures else None
        ),
        "diagnostic_whole_page_to_plain_geomean_latency_ratio": whole_geomean,
        "diagnostic_segment_selective_to_plain_geomean_latency_ratio": selective_geomean,
        "scope": "PRODUCTION_POLICY_END_TO_END",
    }
    (output_dir / "production-policy-summary.json").write_text(
        json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    if hard_failures:
        raise SystemExit(
            f"PRODUCTION_POLICY_FAIL hard={len(hard_failures)} noise={len(noise_failures)}"
        )
    return result


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--run-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    arguments = parser.parse_args()
    result = validate(arguments.run_dir, arguments.output_dir)
    print(
        "PRODUCTION_POLICY_SUMMARY_PASS "
        f"queries={result['query_count']} samples={result['sample_count']}"
    )


if __name__ == "__main__":
    main()
