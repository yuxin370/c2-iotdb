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
"""Summarize the short M8 B0/SECURE correctness, size, and query-throughput run."""

from __future__ import annotations

import argparse
import csv
import math
import statistics
from collections import defaultdict
from pathlib import Path
from typing import Iterable


VARIANTS = ("B0", "SECURE")
DATASET_FIELDS = (
    "encoding",
    "data_type",
    "distribution",
    "shape",
    "compression",
    "dataset_sha256",
)
QUERY_FIELDS = DATASET_FIELDS + ("cache_mode", "concurrency", "workload")
REQUIRED_FIELDS = {
    "variant",
    "repetition",
    "qps",
    "correct",
    "expected_rows",
    "actual_rows",
    "expected_digest",
    "actual_digest",
    "logical_raw_bytes",
    "file_size_bytes",
    "execution_mode",
    "fallback_reason",
    *QUERY_FIELDS,
}


class CoreSummaryError(ValueError):
    """Raised when core evidence is incomplete, duplicated, or incorrect."""


def read_rows(path: Path) -> list[dict[str, str]]:
    with path.open(newline="", encoding="utf-8") as source:
        reader = csv.DictReader(source)
        missing = REQUIRED_FIELDS - set(reader.fieldnames or ())
        if missing:
            raise CoreSummaryError(f"system CSV is missing fields: {sorted(missing)}")
        rows = list(reader)
    if not rows:
        raise CoreSummaryError("system CSV is empty")
    return rows


def _key(row: dict[str, str], fields: tuple[str, ...]) -> tuple[str, ...]:
    return tuple(row[field] for field in fields)


def _positive_float(row: dict[str, str], field: str) -> float:
    try:
        value = float(row[field])
    except (KeyError, ValueError) as error:
        raise CoreSummaryError(f"invalid {field}: {row.get(field)!r}") from error
    if not math.isfinite(value) or value <= 0:
        raise CoreSummaryError(f"{field} must be finite and positive")
    return value


def _positive_int(row: dict[str, str], field: str) -> int:
    try:
        value = int(row[field])
    except (KeyError, ValueError) as error:
        raise CoreSummaryError(f"invalid {field}: {row.get(field)!r}") from error
    if value <= 0:
        raise CoreSummaryError(f"{field} must be positive")
    return value


def summarize(
    rows: Iterable[dict[str, str]], min_repetitions: int
) -> tuple[list[dict[str, object]], list[dict[str, object]], dict[str, object]]:
    if min_repetitions < 1:
        raise CoreSummaryError("minimum repetitions must be positive")

    observations: dict[
        tuple[str, ...], dict[int, dict[str, dict[str, object]]]
    ] = defaultdict(lambda: defaultdict(dict))
    dataset_sizes: dict[tuple[str, ...], dict[str, tuple[int, int]]] = defaultdict(dict)
    row_count = 0

    for row in rows:
        row_count += 1
        variant = row.get("variant", "")
        if variant not in VARIANTS:
            raise CoreSummaryError(f"unexpected core variant: {variant!r}")
        try:
            repetition = int(row["repetition"])
        except (KeyError, ValueError) as error:
            raise CoreSummaryError("invalid repetition") from error
        if repetition < 0:
            raise CoreSummaryError("repetition must be non-negative")
        if row.get("correct", "").lower() != "true":
            raise CoreSummaryError(f"incorrect result reported by {row.get('run_id', 'unknown')}")
        if row["expected_rows"] != row["actual_rows"]:
            raise CoreSummaryError("expected/actual row count mismatch")
        if row["expected_digest"] != row["actual_digest"]:
            raise CoreSummaryError("expected/actual result digest mismatch")

        query_key = _key(row, QUERY_FIELDS)
        by_variant = observations[query_key][repetition]
        if variant in by_variant:
            raise CoreSummaryError("duplicate variant/query/repetition observation")
        by_variant[variant] = {
            "qps": _positive_float(row, "qps"),
            "rows": row["actual_rows"],
            "digest": row["actual_digest"],
            "execution_mode": row["execution_mode"],
            "fallback_reason": row["fallback_reason"],
        }

        dataset_key = _key(row, DATASET_FIELDS)
        size = _positive_int(row, "file_size_bytes")
        raw = _positive_int(row, "logical_raw_bytes")
        previous = dataset_sizes[dataset_key].get(variant)
        if previous is not None and previous != (size, raw):
            raise CoreSummaryError("inconsistent file size for one dataset variant")
        dataset_sizes[dataset_key][variant] = (size, raw)

    compression_rows: list[dict[str, object]] = []
    for dataset_key, variants in sorted(dataset_sizes.items()):
        if set(variants) != set(VARIANTS):
            raise CoreSummaryError("compression evidence is missing B0 or SECURE")
        b0_size, b0_raw = variants["B0"]
        secure_size, secure_raw = variants["SECURE"]
        if b0_raw != secure_raw:
            raise CoreSummaryError("B0 and SECURE logical byte counts differ")
        record: dict[str, object] = dict(zip(DATASET_FIELDS, dataset_key))
        record.update(
            {
                "logical_raw_bytes": b0_raw,
                "b0_file_bytes": b0_size,
                "secure_file_bytes": secure_size,
                "b0_logical_bytes_per_file_byte": b0_raw / b0_size,
                "secure_logical_bytes_per_file_byte": secure_raw / secure_size,
                "secure_to_b0_size_ratio": secure_size / b0_size,
                "secure_size_overhead_percent": (secure_size / b0_size - 1.0) * 100.0,
            }
        )
        compression_rows.append(record)

    throughput_rows: list[dict[str, object]] = []
    paired_count = 0
    for query_key, repetitions in sorted(observations.items()):
        if len(repetitions) < min_repetitions:
            raise CoreSummaryError("query evidence has too few repetitions")
        ratios: list[float] = []
        b0_qps: list[float] = []
        secure_qps: list[float] = []
        secure_modes: set[str] = set()
        secure_fallbacks: set[str] = set()
        for repetition, variants in sorted(repetitions.items()):
            if set(variants) != set(VARIANTS):
                raise CoreSummaryError(f"unpaired B0/SECURE repetition: {repetition}")
            baseline = variants["B0"]
            secure = variants["SECURE"]
            if baseline["rows"] != secure["rows"] or baseline["digest"] != secure["digest"]:
                raise CoreSummaryError("B0 and SECURE query results differ")
            baseline_qps = float(baseline["qps"])
            secure_value = float(secure["qps"])
            b0_qps.append(baseline_qps)
            secure_qps.append(secure_value)
            ratios.append(secure_value / baseline_qps)
            secure_modes.add(str(secure["execution_mode"]))
            secure_fallbacks.add(str(secure["fallback_reason"]))
            paired_count += 1
        record = dict(zip(QUERY_FIELDS, query_key))
        record.update(
            {
                "repetitions": len(repetitions),
                "b0_median_qps": statistics.median(b0_qps),
                "secure_median_qps": statistics.median(secure_qps),
                "secure_to_b0_qps_ratio": statistics.median(ratios),
                "secure_execution_modes": ";".join(sorted(secure_modes)),
                "secure_fallback_reasons": ";".join(sorted(secure_fallbacks)),
            }
        )
        throughput_rows.append(record)

    if not compression_rows or not throughput_rows:
        raise CoreSummaryError("core evidence did not produce summary rows")
    report = {
        "status": "PASS",
        "row_count": row_count,
        "paired_query_repetitions": paired_count,
        "dataset_count": len(compression_rows),
        "query_case_count": len(throughput_rows),
        "median_secure_to_b0_size_ratio": statistics.median(
            float(row["secure_to_b0_size_ratio"]) for row in compression_rows
        ),
        "median_secure_to_b0_qps_ratio": statistics.median(
            float(row["secure_to_b0_qps_ratio"]) for row in throughput_rows
        ),
        "fallback_query_case_count": sum(
            row["secure_fallback_reasons"] != "NONE" for row in throughput_rows
        ),
    }
    return compression_rows, throughput_rows, report


def _write_csv(path: Path, rows: list[dict[str, object]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as target:
        writer = csv.DictWriter(target, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def _write_markdown(
    path: Path,
    compression_rows: list[dict[str, object]],
    throughput_rows: list[dict[str, object]],
    report: dict[str, object],
) -> None:
    workload_ratios: dict[str, list[float]] = defaultdict(list)
    workload_modes: dict[str, set[str]] = defaultdict(set)
    workload_fallbacks: dict[str, set[str]] = defaultdict(set)
    for row in throughput_rows:
        workload = str(row["workload"])
        workload_ratios[workload].append(float(row["secure_to_b0_qps_ratio"]))
        workload_modes[workload].update(str(row["secure_execution_modes"]).split(";"))
        workload_fallbacks[workload].update(str(row["secure_fallback_reasons"]).split(";"))
    lines = [
        "# M8 core benchmark",
        "",
        "Correctness: **PASS**",
        "",
        f"- Validated CSV rows: {report['row_count']}",
        f"- Paired B0/SECURE query repetitions: {report['paired_query_repetitions']}",
        f"- Dataset cases: {report['dataset_count']}",
        f"- Query cases: {report['query_case_count']}",
        "",
        "## Compression/storage",
        "",
        "| Encoding | Type | Distribution | Shape | Compressor | B0 bytes | SECURE bytes | SECURE/B0 | Raw/SECURE |",
        "|---|---|---|---|---|---:|---:|---:|---:|",
    ]
    for row in compression_rows:
        lines.append(
            "| {encoding} | {data_type} | {distribution} | {shape} | {compression} | {b0_file_bytes} | "
            "{secure_file_bytes} | {secure_to_b0_size_ratio:.3f} | "
            "{secure_logical_bytes_per_file_byte:.3f} |".format(**row)
        )
    lines.extend(
        [
            "",
            "## Query throughput",
            "",
            "| Workload | Median SECURE/B0 QPS | SECURE modes | Fallback reasons |",
            "|---|---:|---|---|",
        ]
    )
    for workload, ratios in sorted(workload_ratios.items()):
        lines.append(
            f"| {workload} | {statistics.median(ratios):.3f} | "
            f"{';'.join(sorted(workload_modes[workload]))} | "
            f"{';'.join(sorted(workload_fallbacks[workload]))} |"
        )
    lines.extend(
        [
            "",
            f"Overall median SECURE/B0 file-size ratio: "
            f"**{float(report['median_secure_to_b0_size_ratio']):.3f}**",
            "",
            f"Overall median paired SECURE/B0 query-throughput ratio: "
            f"**{float(report['median_secure_to_b0_qps_ratio']):.3f}**",
            "",
            f"SECURE query cases reporting fallback: **{report['fallback_query_case_count']}**",
            "",
            "Detailed results: `compression.csv` and `query-throughput.csv`.",
        ]
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--system-csv", required=True, type=Path)
    parser.add_argument("--compression-csv", required=True, type=Path)
    parser.add_argument("--throughput-csv", required=True, type=Path)
    parser.add_argument("--output-md", required=True, type=Path)
    parser.add_argument("--min-repetitions", required=True, type=int)
    arguments = parser.parse_args()
    try:
        compression_rows, throughput_rows, report = summarize(
            read_rows(arguments.system_csv), arguments.min_repetitions
        )
        _write_csv(arguments.compression_csv, compression_rows)
        _write_csv(arguments.throughput_csv, throughput_rows)
        _write_markdown(arguments.output_md, compression_rows, throughput_rows, report)
    except (CoreSummaryError, OSError) as error:
        print(f"M8 core summary failed: {error}", file=__import__("sys").stderr)
        return 2
    print(
        "M8 core summary PASS: "
        f"datasets={report['dataset_count']} query_cases={report['query_case_count']} "
        f"size_ratio={float(report['median_secure_to_b0_size_ratio']):.3f} "
        f"qps_ratio={float(report['median_secure_to_b0_qps_ratio']):.3f}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
