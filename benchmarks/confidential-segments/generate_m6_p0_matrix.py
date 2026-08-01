#!/usr/bin/env python3
"""Generate the frozen M6 P0 correctness matrix definition.

The matrix is a covering array for data semantics (nulls, deletions, boundary and result shape)
over an exhaustive product of public file/query dimensions.  It is a definition, not execution
evidence: observed row counts, digests, telemetry and publication outcomes belong in the host raw
CSV and are checked by analyze_m6_p0_host_validation.py.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
from pathlib import Path


SCHEMA_VERSION = "CCDB-M6-P0-MATRIX-1"
FILE_FORMATS = ("B0_V4", "FINAL_FEATURE_OFF_V4", "SECURE_V5")
LAYOUTS = (("single_page", 1, 1), ("multi_page", 4, 1), ("multi_chunk", 8, 2))
SCAN_ORDERS = ("ascending", "descending")
ALIGNED = ("true", "false")
NULL_DENSITIES = ("0", "0.01", "0.5", "0.9", "1")
DELETION_SHAPES = (
    "none",
    "single_interval",
    "multiple_intervals",
    "page_boundary",
    "chunk_boundary",
)
RESULT_SHAPES = ("normal", "tail_pack_or_run", "empty_result", "full_result")

# Every legal type requested by the frozen specification is present.  Favorability is assigned at
# encoding level so every encoding has at least one favorable, neutral and adverse distribution.
DATASETS = (
    ("TS_2DIFF", "INT32", "small_delta", "favorable"),
    ("TS_2DIFF", "INT64", "random_walk", "neutral"),
    ("TS_2DIFF", "DATE", "overflow_boundary", "adverse"),
    ("TS_2DIFF", "TIMESTAMP", "small_delta", "favorable"),
    ("TS_2DIFF", "FLOAT", "raw_floating_fallback", "adverse"),
    ("TS_2DIFF", "DOUBLE", "random_walk", "neutral"),
    ("RLE", "BOOLEAN", "long_runs", "favorable"),
    ("RLE", "INT32", "short_runs", "neutral"),
    ("RLE", "DATE", "pseudo_random", "adverse"),
    ("RLE", "INT64", "bit_packed_tail", "neutral"),
    ("RLE", "TIMESTAMP", "long_runs", "favorable"),
    ("RLE", "FLOAT", "pseudo_random", "adverse"),
    ("RLE", "DOUBLE", "short_runs", "neutral"),
    ("DICTIONARY", "TEXT", "cardinality_4", "favorable"),
    ("DICTIONARY", "STRING", "cardinality_64", "neutral"),
    ("DICTIONARY", "TEXT", "near_row_count", "adverse"),
)

WORKLOADS = (
    ("projection", "NONE", "1"),
    ("point", "NONE", "0.000001"),
    ("narrow", "NONE", "0.001"),
    ("time_1pct", "NONE", "0.01"),
    ("time_10pct", "NONE", "0.1"),
    ("time_50pct", "NONE", "0.5"),
    ("time_100pct", "NONE", "1"),
    ("value_predicate", "NONE", "0.5"),
    ("time_value_predicate", "NONE", "0.25"),
    ("offset_limit", "NONE", "0.1"),
    ("count", "COUNT", "1"),
    ("sum", "SUM", "1"),
    ("avg", "AVG", "1"),
    ("min", "MIN", "1"),
    ("max", "MAX", "1"),
)

FIELDS = (
    "schema_version",
    "matrix_key",
    "file_format",
    "encoding",
    "data_type",
    "distribution",
    "distribution_class",
    "aligned",
    "layout",
    "page_count",
    "chunk_count",
    "scan_order",
    "null_density",
    "deletion_shape",
    "result_shape",
    "query_type",
    "aggregation_kind",
    "aggregation_execution_layer",
    "projection",
    "selectivity",
    "offset",
    "limit",
    "expected_execution_mode",
    "expected_fallback_reason",
)


def allowed_workloads(data_type: str):
    for workload in WORKLOADS:
        if data_type in {"BOOLEAN", "TEXT", "STRING"} and workload[1] in {"SUM", "AVG"}:
            continue
        yield workload


def expected_mode(
    file_format: str,
    aligned: str,
    scan_order: str,
    deletion_shape: str,
    query_type: str,
) -> tuple[str, str]:
    if file_format == "B0_V4":
        return "LEGACY_V4", "NONE"
    if file_format == "FINAL_FEATURE_OFF_V4":
        return "FEATURE_OFF_V4", "NONE"
    # Public reader precedence is evidence-relevant: trusted persisted deletions require complete
    # v5 verification before materialization; unsupported expressions are classified before the
    # physical aligned/non-aligned layout is inspected.
    if deletion_shape != "none":
        return "AUTHENTICATED_WHOLE_PAGE_FALLBACK", "DELETION_REQUIRES_MATERIALIZATION"
    if query_type in {"value_predicate", "time_value_predicate"}:
        return "AUTHENTICATED_WHOLE_PAGE_FALLBACK", "OPERATOR_REQUIRES_MATERIALIZATION"
    if aligned == "false":
        return "AUTHENTICATED_WHOLE_PAGE_FALLBACK", "NON_ALIGNED_LAYOUT"
    if query_type == "offset_limit" or scan_order == "descending":
        return "AUTHENTICATED_SELECTIVE_MATERIALIZED", "NONE"
    return "AUTHENTICATED_SELECTIVE_DIRECT", "NONE"


def matrix_rows() -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    semantics_index = 0
    seen: set[str] = set()
    for encoding, data_type, distribution, distribution_class in DATASETS:
        for file_format in FILE_FORMATS:
            for aligned in ALIGNED:
                for layout, page_count, chunk_count in LAYOUTS:
                    for scan_order in SCAN_ORDERS:
                        for query_type, aggregation_kind, selectivity in allowed_workloads(data_type):
                            null_density = NULL_DENSITIES[semantics_index % len(NULL_DENSITIES)]
                            deletion_shape = DELETION_SHAPES[
                                (semantics_index // len(NULL_DENSITIES)) % len(DELETION_SHAPES)
                            ]
                            result_shape = RESULT_SHAPES[
                                (semantics_index // (len(NULL_DENSITIES) * len(DELETION_SHAPES)))
                                % len(RESULT_SHAPES)
                            ]
                            semantics_index += 1
                            mode, fallback = expected_mode(
                                file_format,
                                aligned,
                                scan_order,
                                deletion_shape,
                                query_type,
                            )
                            canonical = "\x1f".join(
                                (
                                    file_format,
                                    encoding,
                                    data_type,
                                    distribution,
                                    aligned,
                                    layout,
                                    scan_order,
                                    null_density,
                                    deletion_shape,
                                    result_shape,
                                    query_type,
                                    aggregation_kind,
                                )
                            )
                            matrix_key = "m6p0-" + hashlib.sha256(canonical.encode()).hexdigest()
                            if matrix_key in seen:
                                raise AssertionError(f"duplicate matrix key: {matrix_key}")
                            seen.add(matrix_key)
                            rows.append(
                                {
                                    "schema_version": SCHEMA_VERSION,
                                    "matrix_key": matrix_key,
                                    "file_format": file_format,
                                    "encoding": encoding,
                                    "data_type": data_type,
                                    "distribution": distribution,
                                    "distribution_class": distribution_class,
                                    "aligned": aligned,
                                    "layout": layout,
                                    "page_count": str(page_count),
                                    "chunk_count": str(chunk_count),
                                    "scan_order": scan_order,
                                    "null_density": null_density,
                                    "deletion_shape": deletion_shape,
                                    "result_shape": result_shape,
                                    "query_type": query_type,
                                    "aggregation_kind": aggregation_kind,
                                    "aggregation_execution_layer": (
                                        "ENGINE" if aggregation_kind != "NONE" else "NOT_APPLICABLE"
                                    ),
                                    "projection": "all" if query_type == "projection" else "single",
                                    "selectivity": selectivity,
                                    "offset": "10" if query_type == "offset_limit" else "0",
                                    "limit": "100" if query_type == "offset_limit" else "9223372036854775807",
                                    "expected_execution_mode": mode,
                                    "expected_fallback_reason": fallback,
                                }
                            )
    return rows


def write_matrix(csv_path: Path, summary_path: Path) -> int:
    rows = matrix_rows()
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    with csv_path.open("w", newline="", encoding="utf-8") as target:
        writer = csv.DictWriter(target, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)
    counts = {
        "rows": len(rows),
        "keys": len({row["matrix_key"] for row in rows}),
        "formats": len({row["file_format"] for row in rows}),
        "types": len({row["data_type"] for row in rows}),
        "queries": len({row["query_type"] for row in rows}),
    }
    summary_path.write_text(
        "\n".join(
            (
                "# M6 P0 Matrix Summary",
                "",
                f"Schema: `{SCHEMA_VERSION}`",
                "",
                f"Frozen unique keys: **{counts['keys']:,}** (rows: {counts['rows']:,}).",
                "",
                f"Coverage: {counts['formats']} file formats, {counts['types']} legal data types, "
                f"{counts['queries']} query forms, aligned/non-aligned, single-page/multi-page/"
                "multi-chunk, ascending/descending.",
                "",
                "Null density, deletion shape and boundary/result cases are a deterministic covering "
                "array over the exhaustive public-path dimensions; they are not claimed as a full "
                "Cartesian product. Each encoding has favorable, neutral and adverse distributions.",
                "",
                "This file is an execution definition only. A row becomes PASS only when host raw "
                "evidence contains the same matrix_key with matching public-reader row count, result "
                "digest, execution telemetry and publication result.",
                "",
            )
        ),
        encoding="utf-8",
    )
    return len(rows)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output-csv", required=True, type=Path)
    parser.add_argument("--summary", required=True, type=Path)
    arguments = parser.parse_args()
    write_matrix(arguments.output_csv, arguments.summary)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
