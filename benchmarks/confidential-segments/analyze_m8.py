#!/usr/bin/env python3
"""Validate CCDB M8 raw evidence and emit per-workload four-gate dashboards."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import random
import statistics
import sys
from pathlib import Path


VARIANTS = (
    "B0",
    "B0_REPEAT",
    "BOFF",
    "BPAGE",
    "BSEG_ALL",
    "BSEG_SELECT_MATERIALIZE",
    "SECURE",
)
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
DATASET_FIELDS = ("encoding", "data_type", "distribution", "shape", "compression")
FULL_PROFILE_DATASETS = (
    ("TS_2DIFF", "INT32", "stable"),
    ("TS_2DIFF", "INT32", "random_walk"),
    ("TS_2DIFF", "INT32", "jumps"),
    ("RLE", "INT64", "long_runs"),
    ("RLE", "INT64", "alternating"),
    ("RLE", "INT64", "pseudo_random"),
    ("RLE", "FLOAT", "long_runs"),
    ("RLE", "DOUBLE", "long_runs"),
    ("DICTIONARY", "TEXT", "cardinality_4"),
    ("DICTIONARY", "TEXT", "cardinality_64"),
    ("DICTIONARY", "TEXT", "high_cardinality"),
    ("TS_2DIFF", "DOUBLE", "nab_machine_temperature_system_failure"),
)
FROZEN_REQUIRED_DATASETS = (
    ("RLE", "INT64", "short_runs"),
    ("RLE", "INT64", "bit_packed_tail"),
    ("DICTIONARY", "TEXT", "cardinality_1"),
    ("DICTIONARY", "TEXT", "cardinality_2"),
    ("DICTIONARY", "TEXT", "cardinality_64"),
    ("DICTIONARY", "TEXT", "high_cardinality"),
    ("DICTIONARY", "TEXT", "near_row_count"),
    ("TS_2DIFF", "INT32", "overflow_boundary"),
    ("TS_2DIFF", "DOUBLE", "raw_floating_fallback"),
)
FULL_PROFILE_WORKLOADS = (
    ("point", "0.000000", False),
    ("narrow_16", "0.000000", False),
    ("time_1pct", "0.010000", False),
    ("time_10pct", "0.100000", False),
    ("time_50pct", "0.500000", False),
    ("time_100pct", "1.000000", False),
    ("projection_full", "1.000000", False),
    ("value_filter", "0.500000", False),
    ("combined_filter", "0.250000", False),
    ("offset_10_limit_100", "0.000000", False),
    ("count", "1.000000", False),
    ("min", "1.000000", False),
    ("max", "1.000000", False),
    ("sum", "1.000000", True),
    ("avg", "1.000000", True),
)
CANONICAL_SYSTEM_REQUIRED = {
    "schema_version",
    "profile",
    "variant",
    "run_id",
    "repetition",
    "source_identity",
    "B0_identity",
    "dataset",
    "dataset_seed",
    "dataset_sha256",
    "encoding",
    "data_type",
    "distribution",
    "aligned",
    "compressor",
    "input_order",
    "scan_order",
    "null_density",
    "deletion_shape",
    "query_type",
    "aggregation_kind",
    "aggregation_execution_layer",
    "projection",
    "selectivity",
    "offset",
    "limit",
    "concurrency",
    "cache_state",
    "expected_row_count",
    "actual_row_count",
    "result_digest",
    "execution_mode",
    "fallback_reason",
    "elapsed_time",
    "QPS",
    "median",
    "p95",
    "p99",
    "process_CPU_time",
    "allocated_bytes_per_query",
    "RSS",
    "live_heap",
    "old_gen",
    "direct_buffer_peak",
    "GC_count",
    "GC_time",
    "physical_bytes_read",
    "selected_ciphertext_bytes",
    "available_ciphertext_bytes",
    "opened_segment_count",
    "output_bytes",
    "output_rows",
    "encoded_plaintext_bytes",
    "total_file_bytes",
    "storage_amplification",
}
SYSTEM_REQUIRED = CANONICAL_SYSTEM_REQUIRED | {
    "variant",
    "run_id",
    "commit",
    "repetition",
    "dataset_name",
    "dataset_seed",
    "dataset_sha256",
    "execution_mode",
    "rows",
    "checksum",
    "expected_rows",
    "actual_rows",
    "expected_digest",
    "actual_digest",
    "elapsed_nanos",
    "qps",
    "median_latency_nanos",
    "p95_latency_nanos",
    "p99_latency_nanos",
    "process_cpu_nanos",
    "allocated_bytes_per_query",
    "live_heap_bytes",
    "old_gen_bytes",
    "direct_memory_bytes",
    "peak_heap_bytes",
    "peak_old_gen_bytes",
    "rss_bytes",
    "direct_buffer_bytes",
    "gc_time_millis",
    "gc_collections",
    "physical_bytes_read",
    "selected_ciphertext_bytes",
    "available_ciphertext_bytes",
    "opened_segments",
    "fallback_reason",
    "output_bytes",
    "output_rows",
    "authenticated_bytes_opened",
    "segments_opened",
    "directory_cache_hits",
    "directory_cache_misses",
    "query_fallbacks",
    "logical_raw_bytes",
    "encoded_plaintext_bytes",
    "file_size_bytes",
    "file_bytes",
    "storage_amplification",
    "aligned_state",
    "compressor",
    "query_type",
    "aggregation_execution_layer",
    "cache_state",
    "final_tree_identity",
    "correct",
    *WORKLOAD_FIELDS,
}
SYSTEM_NUMERIC_FIELDS = {
    "repetition",
    "rows",
    "expected_rows",
    "actual_rows",
    "elapsed_nanos",
    "qps",
    "median_latency_nanos",
    "p95_latency_nanos",
    "p99_latency_nanos",
    "process_cpu_nanos",
    "allocated_bytes_per_query",
    "live_heap_bytes",
    "old_gen_bytes",
    "direct_memory_bytes",
    "peak_heap_bytes",
    "peak_old_gen_bytes",
    "rss_bytes",
    "direct_buffer_bytes",
    "gc_time_millis",
    "gc_collections",
    "physical_bytes_read",
    "selected_ciphertext_bytes",
    "available_ciphertext_bytes",
    "opened_segments",
    "output_bytes",
    "output_rows",
    "authenticated_bytes_opened",
    "segments_opened",
    "directory_cache_hits",
    "directory_cache_misses",
    "query_fallbacks",
    "logical_raw_bytes",
    "encoded_plaintext_bytes",
    "file_size_bytes",
    "file_bytes",
    "storage_amplification",
    "concurrency",
    "selectivity",
    "offset_rows",
    "limit_rows",
    "null_density",
    "dataset_seed",
    "offset",
    "limit",
    "expected_row_count",
    "actual_row_count",
    "elapsed_time",
    "QPS",
    "median",
    "p95",
    "p99",
    "process_CPU_time",
    "RSS",
    "live_heap",
    "old_gen",
    "direct_buffer_peak",
    "GC_count",
    "GC_time",
    "opened_segment_count",
    "total_file_bytes",
}
AGGREGATE_WORKLOADS = {"count", "sum", "avg", "min", "max"}
ENGINE_AGGREGATION_LAYERS = {"ENGINE"}
G4_REQUIRED = (
    "aead_known_answer_and_tamper",
    "identity_swap_matrix",
    "structure_delete_duplicate_reorder_truncate_garbage",
    "encoding_metadata_tamper",
    "append_recovery_compaction_nonce_audit",
    "failure_atomicity_no_plaintext_cache_or_fallback",
    "bounded_parser_and_coverage_guided_fuzz",
    "key_lifecycle_and_secret_redaction",
    "independent_human_security_review",
    "documented_residual_leakage_and_rollback",
)


class EvidenceError(Exception):
    pass


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--system-csv", required=True, type=Path)
    parser.add_argument("--payload-b0", required=True, type=Path)
    parser.add_argument("--payload-secure", required=True, type=Path)
    parser.add_argument("--g4-json", type=Path)
    parser.add_argument("--output-csv", required=True, type=Path)
    parser.add_argument("--output-md", required=True, type=Path)
    parser.add_argument("--min-repetitions", type=int, default=10)
    parser.add_argument("--bootstrap-samples", type=int, default=2000)
    parser.add_argument("--seed", type=int, default=0xCCDB10)
    parser.add_argument("--allow-fail", action="store_true")
    return parser.parse_args()


def read_csv(path: Path, required: set[str]) -> list[dict[str, str]]:
    if not path.is_file():
        raise EvidenceError(f"missing evidence file: {path}")
    with path.open(newline="", encoding="utf-8") as source:
        reader = csv.DictReader(source)
        fields = set(reader.fieldnames or ())
        missing = sorted(required - fields)
        if missing:
            raise EvidenceError(f"{path}: missing columns: {', '.join(missing)}")
        rows = list(reader)
    if not rows:
        raise EvidenceError(f"{path}: no data rows")
    return rows


def workload_key(row: dict[str, str]) -> tuple[str, ...]:
    return tuple(row[name] for name in WORKLOAD_FIELDS)


def workload_label(key: tuple[str, ...]) -> str:
    return "/".join(key)


def finite_number(row: dict[str, str], name: str) -> float:
    try:
        value = float(row[name])
    except (KeyError, ValueError) as error:
        raise EvidenceError(f"invalid {name}: {row.get(name)!r}") from error
    if not math.isfinite(value) or value < 0:
        raise EvidenceError(f"non-finite or negative {name}: {value}")
    return value


def median(values: list[float]) -> float:
    if not values:
        raise EvidenceError("median of empty evidence")
    return float(statistics.median(values))


def ratio(numerator: float, denominator: float) -> float:
    if denominator == 0:
        return 1.0 if numerator == 0 else math.inf
    return numerator / denominator


def percentile(sorted_values: list[float], fraction: float) -> float:
    if not sorted_values:
        raise EvidenceError("percentile of empty evidence")
    position = (len(sorted_values) - 1) * fraction
    lower = int(math.floor(position))
    upper = int(math.ceil(position))
    if lower == upper:
        return sorted_values[lower]
    weight = position - lower
    return sorted_values[lower] * (1.0 - weight) + sorted_values[upper] * weight


def paired_bootstrap_ratio(
    baseline: list[float],
    candidate: list[float],
    samples: int,
    seed: int,
) -> tuple[float, float, float]:
    if len(baseline) != len(candidate) or not baseline:
        raise EvidenceError("unpaired bootstrap inputs")
    point = ratio(median(candidate), median(baseline))
    generator = random.Random(seed)
    size = len(baseline)
    bootstrapped: list[float] = []
    for _ in range(samples):
        indices = [generator.randrange(size) for _ in range(size)]
        base_sample = [baseline[index] for index in indices]
        candidate_sample = [candidate[index] for index in indices]
        bootstrapped.append(ratio(median(candidate_sample), median(base_sample)))
    bootstrapped.sort()
    return point, percentile(bootstrapped, 0.025), percentile(bootstrapped, 0.975)


def stable_seed(root: int, *parts: str) -> int:
    digest = hashlib.sha256("\x1f".join(parts).encode()).digest()
    return root ^ int.from_bytes(digest[:8], "big")


def validate_system(
    rows: list[dict[str, str]], min_repetitions: int
) -> dict[tuple[str, ...], dict[str, dict[int, dict[str, str]]]]:
    profiles = {row["profile"].strip().lower() for row in rows}
    if profiles == {"smoke"}:
        raise EvidenceError("smoke profile is NOT EVALUATED")
    if profiles != {"full"}:
        raise EvidenceError(f"mixed or unknown profile values: {sorted(profiles)}")
    if {row["schema_version"] for row in rows} != {"CCDB-M8-SYSTEM-2"}:
        raise EvidenceError("unsupported or mixed schema_version")
    b0_identities = {row["B0_identity"] for row in rows}
    if len(b0_identities) != 1:
        raise EvidenceError("mixed B0 identity")
    b0_identity = next(iter(b0_identities))
    grouped: dict[tuple[str, ...], dict[str, dict[int, dict[str, str]]]] = {}
    seen: set[tuple[str, int, tuple[str, ...]]] = set()
    seen_external_run_ids: set[str] = set()
    for row in rows:
        variant = row["variant"]
        if variant not in VARIANTS:
            raise EvidenceError(f"unknown variant: {variant}")
        try:
            repetition = int(row["repetition"])
        except ValueError as error:
            raise EvidenceError(f"invalid repetition: {row['repetition']!r}") from error
        if repetition < 0:
            raise EvidenceError(f"negative repetition: {repetition}")
        key = workload_key(row)
        run_id = (variant, repetition, key)
        if run_id in seen:
            raise EvidenceError(f"duplicate run id: {variant}/{repetition}/{workload_label(key)}")
        seen.add(run_id)
        external_run_id = row["run_id"].strip()
        if not external_run_id or external_run_id in seen_external_run_ids:
            raise EvidenceError(f"empty or duplicate run_id: {external_run_id!r}")
        seen_external_run_ids.add(external_run_id)
        if row["correct"].lower() != "true":
            raise EvidenceError(f"incorrect result row: {variant}/{repetition}/{workload_label(key)}")
        for field in SYSTEM_NUMERIC_FIELDS:
            finite_number(row, field)
        for field in SYSTEM_REQUIRED - SYSTEM_NUMERIC_FIELDS - {"checksum", "correct"}:
            if not row[field].strip():
                raise EvidenceError(f"empty {field}: {external_run_id}")
        if not is_sha256(row["dataset_sha256"]):
            raise EvidenceError(f"invalid dataset_sha256: {external_run_id}")
        if not is_sha256(row["expected_digest"]) or not is_sha256(row["actual_digest"]):
            raise EvidenceError(f"invalid result digest: {external_run_id}")
        if (row["expected_rows"], row["expected_digest"]) != (
            row["actual_rows"],
            row["actual_digest"],
        ):
            raise EvidenceError(f"expected/actual result mismatch: {external_run_id}")
        if row["actual_rows"] != row["rows"] or row["output_rows"] != row["actual_rows"]:
            raise EvidenceError(f"row-count aliases disagree: {external_run_id}")
        aliases = (
            ("aligned_state", "shape"),
            ("compressor", "compression"),
            ("query_type", "workload"),
            ("cache_state", "cache_mode"),
            ("file_size_bytes", "file_bytes"),
            ("live_heap_bytes", "peak_heap_bytes"),
            ("old_gen_bytes", "peak_old_gen_bytes"),
            ("direct_memory_bytes", "direct_buffer_bytes"),
            ("selected_ciphertext_bytes", "authenticated_bytes_opened"),
            ("opened_segments", "segments_opened"),
            ("source_identity", "commit"),
            ("source_identity", "final_tree_identity"),
            ("dataset", "dataset_name"),
            ("offset", "offset_rows"),
            ("limit", "limit_rows"),
            ("expected_row_count", "expected_rows"),
            ("actual_row_count", "actual_rows"),
            ("result_digest", "actual_digest"),
            ("elapsed_time", "elapsed_nanos"),
            ("QPS", "qps"),
            ("median", "median_latency_nanos"),
            ("p95", "p95_latency_nanos"),
            ("p99", "p99_latency_nanos"),
            ("process_CPU_time", "process_cpu_nanos"),
            ("RSS", "rss_bytes"),
            ("live_heap", "peak_heap_bytes"),
            ("old_gen", "peak_old_gen_bytes"),
            ("direct_buffer_peak", "direct_buffer_bytes"),
            ("GC_count", "gc_collections"),
            ("GC_time", "gc_time_millis"),
            ("opened_segment_count", "segments_opened"),
            ("total_file_bytes", "file_bytes"),
        )
        for canonical, compatibility in aliases:
            if row[canonical] != row[compatibility]:
                raise EvidenceError(
                    f"inconsistent {canonical}/{compatibility}: {external_run_id}"
                )
        expected_aligned = "true" if row["shape"] == "aligned" else "false"
        if row["aligned"].lower() != expected_aligned:
            raise EvidenceError(f"inconsistent aligned/shape: {external_run_id}")
        if variant in {"B0", "B0_REPEAT"}:
            if row["source_identity"] != b0_identity:
                raise EvidenceError(f"B0 source identity mismatch: {external_run_id}")
        elif row["source_identity"] == b0_identity:
            raise EvidenceError(f"final row is bound to B0 identity: {external_run_id}")
        mode = row["execution_mode"].upper()
        if variant in {"B0", "B0_REPEAT"} and mode != "LEGACY_V4":
            raise EvidenceError(f"B0 row has non-legacy execution mode: {external_run_id}")
        if variant == "BOFF" and mode != "FEATURE_OFF_V4":
            raise EvidenceError(f"feature-off row has wrong execution mode: {external_run_id}")
        if variant not in {"B0", "B0_REPEAT", "BOFF"} and not mode.startswith(
            "AUTHENTICATED_"
        ):
            raise EvidenceError(f"secure row has unauthenticated execution mode: {external_run_id}")
        aggregate_layer = row["aggregation_execution_layer"].strip().upper()
        if row["workload"].lower() in AGGREGATE_WORKLOADS:
            expected_kind = row["workload"].upper()
            if row["aggregation_kind"].upper() != expected_kind:
                raise EvidenceError(f"aggregation kind mismatch: {external_run_id}")
            if variant in {"B0", "B0_REPEAT"}:
                if aggregate_layer != "HARNESS_REFERENCE":
                    raise EvidenceError(f"B0 oracle layer mismatch: {external_run_id}")
            elif aggregate_layer not in ENGINE_AGGREGATION_LAYERS:
                raise EvidenceError(f"harness aggregation is forbidden: {external_run_id}")
        elif aggregate_layer != "NOT_APPLICABLE" or row["aggregation_kind"] != "NONE":
            raise EvidenceError(f"non-aggregate row has aggregate metadata: {external_run_id}")
        validate_query_telemetry(row, external_run_id)
        grouped.setdefault(key, {}).setdefault(variant, {})[repetition] = row

    final_identities = {
        row["source_identity"]
        for row in rows
        if row["variant"] not in {"B0", "B0_REPEAT"}
    }
    if len(final_identities) != 1:
        raise EvidenceError("final variants are not bound to one source identity")
    for key, variants in grouped.items():
        if set(variants) != set(VARIANTS):
            missing = sorted(set(VARIANTS) - set(variants))
            raise EvidenceError(f"{workload_label(key)}: missing variants {missing}")
        repetition_sets = [set(variants[variant]) for variant in VARIANTS]
        if any(value != repetition_sets[0] for value in repetition_sets[1:]):
            raise EvidenceError(f"{workload_label(key)}: unpaired repetition sets")
        if len(repetition_sets[0]) < min_repetitions:
            raise EvidenceError(
                f"{workload_label(key)}: only {len(repetition_sets[0])} repetitions; "
                f"need {min_repetitions}"
            )
        for repetition in repetition_sets[0]:
            reference = variants["B0"][repetition]
            for variant in VARIANTS[1:]:
                candidate = variants[variant][repetition]
                if (candidate["actual_rows"], candidate["actual_digest"]) != (
                    reference["actual_rows"],
                    reference["actual_digest"],
                ):
                    raise EvidenceError(
                        f"result mismatch: {variant}/{repetition}/{workload_label(key)}"
                    )
    return grouped


def validate_query_telemetry(row: dict[str, str], run_id: str) -> None:
    mode = row["execution_mode"].strip().upper()
    reason = row["fallback_reason"].strip().upper()
    selected = finite_number(row, "selected_ciphertext_bytes")
    available = finite_number(row, "available_ciphertext_bytes")
    opened = finite_number(row, "opened_segments")
    allowed_modes = {
        "LEGACY_V4",
        "FEATURE_OFF_V4",
        "AUTHENTICATED_SELECTIVE_DIRECT",
        "AUTHENTICATED_SELECTIVE_MATERIALIZED",
        "AUTHENTICATED_WHOLE_PAGE_FALLBACK",
    }
    if mode not in allowed_modes:
        raise EvidenceError(f"unknown execution mode: {run_id}/{mode}")
    if mode == "AUTHENTICATED_WHOLE_PAGE_FALLBACK":
        if reason == "NONE":
            raise EvidenceError(f"fallback mode without reason: {run_id}")
    elif reason != "NONE":
        raise EvidenceError(f"non-fallback mode has fallback reason: {run_id}")
    if mode in {
        "AUTHENTICATED_SELECTIVE_DIRECT",
        "AUTHENTICATED_SELECTIVE_MATERIALIZED",
    }:
        if available <= 0 or selected > available or (selected > 0 and opened <= 0):
            raise EvidenceError(f"inconsistent selective telemetry: {run_id}")
        if float(row["selectivity"]) < 1.0 and selected >= available:
            raise EvidenceError(f"selective query opened all ciphertext: {run_id}")
    elif mode == "AUTHENTICATED_WHOLE_PAGE_FALLBACK":
        if available <= 0 or selected > available or opened <= 0:
            raise EvidenceError(f"inconsistent fallback telemetry: {run_id}")
    elif selected != 0 or available != 0 or opened != 0:
        raise EvidenceError(f"v4 row reports authenticated ciphertext: {run_id}")


def validate_full_profile_coverage(rows: list[dict[str, str]]) -> None:
    """Reject a statistically complete but selectively omitted full-profile matrix."""
    actual_datasets = {
        (row["encoding"], row["data_type"], row["distribution"]) for row in rows
    }
    expected_datasets = set(FULL_PROFILE_DATASETS)
    if actual_datasets != expected_datasets:
        missing = sorted(expected_datasets - actual_datasets)
        extra = sorted(actual_datasets - expected_datasets)
        raise EvidenceError(
            f"full profile dataset mismatch: missing={missing}, extra={extra}"
        )

    actual_keys = {workload_key(row) for row in rows}
    expected_keys: set[tuple[str, ...]] = set()
    for encoding, data_type, distribution in sorted(expected_datasets):
        for shape in ("aligned", "non_aligned"):
            for compression in ("UNCOMPRESSED", "SNAPPY"):
                for cache_mode in ("cold_cache", "warm_cache"):
                    for concurrency in ("1", "4", "16"):
                        for workload, selectivity, numeric_only in FULL_PROFILE_WORKLOADS:
                            if numeric_only and data_type == "TEXT":
                                continue
                            projection = "all" if workload == "projection_full" else "single"
                            offset_rows = "10" if workload == "offset_10_limit_100" else "0"
                            limit_rows = (
                                "100"
                                if workload == "offset_10_limit_100"
                                else str(2**63 - 1)
                            )
                            expected_keys.add(
                                (
                                    encoding,
                                    data_type,
                                    distribution,
                                    shape,
                                    compression,
                                    "ordered",
                                    "ascending",
                                    "0",
                                    "none",
                                    cache_mode,
                                    concurrency,
                                    workload,
                                    projection,
                                    selectivity,
                                    offset_rows,
                                    limit_rows,
                                )
                            )
    if len(expected_keys) != 4_176:
        raise EvidenceError(f"internal full-profile contract is {len(expected_keys)}, not 4176")
    missing_keys = sorted(expected_keys - actual_keys)
    extra_keys = sorted(actual_keys - expected_keys)
    if missing_keys or extra_keys:
        preview = [workload_label(key) for key in missing_keys[:5]]
        raise EvidenceError(
            f"full profile key mismatch: missing {len(missing_keys)}, extra {len(extra_keys)}; "
            f"first_missing={preview}"
        )


def frozen_p0_coverage_rows(rows: list[dict[str, str]]) -> list[dict[str, str]]:
    """Turn frozen P0 dimensions absent from the current raw schema into hard gate failures."""

    def values(name: str) -> set[str]:
        if any(name not in row or not row[name].strip() for row in rows):
            return set()
        return {row[name].strip().lower() for row in rows}

    checks: list[tuple[str, bool, str]] = []
    actual_datasets = {
        (row["encoding"], row["data_type"], row["distribution"]) for row in rows
    }
    checks.append(
        (
            "frozen_dataset_distributions",
            set(FROZEN_REQUIRED_DATASETS).issubset(actual_datasets),
            "raw evidence must include short/tail RLE, Dictionary 1/2/64/4096/near-row and "
            "TS_2DIFF overflow/raw-floating cases",
        )
    )
    checks.append(
        (
            "legal_data_types",
            {"date", "timestamp", "string"}.issubset(
                {row["data_type"].strip().lower() for row in rows}
            ),
            "raw evidence must contain legal DATE, TIMESTAMP and STRING variants",
        )
    )
    input_orders = values("input_order")
    checks.append(
        (
            "input_order",
            {"ordered", "out_of_order"}.issubset(input_orders),
            "raw evidence must contain ordered and allowed out-of-order inputs",
        )
    )
    reproducible_data = all(
        row.get("dataset_seed", "").strip()
        and is_sha256(row.get("dataset_sha256", "").strip())
        for row in rows
    )
    checks.append(
        (
            "reproducible_logical_data",
            reproducible_data,
            "every raw row must bind a generator seed and exact logical-data SHA-256",
        )
    )
    scan_orders = values("scan_order")
    checks.append(
        (
            "scan_order",
            {"ascending", "descending"}.issubset(scan_orders),
            "raw evidence must contain ascending and descending end-to-end scans",
        )
    )
    null_densities = values("null_density")
    checks.append(
        (
            "null_density",
            {"0", "0.01", "0.5", "1"}.issubset(null_densities),
            "raw evidence must contain null densities 0, 0.01, 0.5 and 1",
        )
    )
    deletion_cases = values("deletion_shape")
    checks.append(
        (
            "deletion",
            {
                "none",
                "single_point",
                "contiguous_range",
                "cross_page",
                "cross_chunk",
            }.issubset(deletion_cases),
            "raw evidence must contain none, point, range, cross-page and cross-chunk deletions",
        )
    )
    aggregate_rows = {
        "count",
        "sum",
        "avg",
        "min",
        "max",
    }
    aggregation_is_engine = all(
        row.get("aggregation_execution_layer", "").strip().upper()
        in ENGINE_AGGREGATION_LAYERS
        for row in rows
        if row["workload"] in aggregate_rows
    ) and any(row["workload"] in aggregate_rows for row in rows)
    checks.append(
        (
            "engine_aggregation",
            aggregation_is_engine,
            "COUNT/SUM/AVG/MIN/MAX rows must execute in the IoTDB engine, not the harness",
        )
    )
    required_observation_fields = (
        "process_cpu_nanos",
        "physical_bytes_read",
        "fallback_reason",
        "output_bytes",
        "selected_ciphertext_bytes",
        "available_ciphertext_bytes",
        "opened_segments",
    )
    observations_complete = all(
        all(field in row and row[field].strip() for field in required_observation_fields)
        for row in rows
    )
    if observations_complete:
        for row in rows:
            for field in (
                "process_cpu_nanos",
                "physical_bytes_read",
                "output_bytes",
                "selected_ciphertext_bytes",
                "available_ciphertext_bytes",
                "opened_segments",
            ):
                finite_number(row, field)
    checks.append(
        (
            "required_observations",
            observations_complete,
            "raw rows must record CPU time, bytes read, fallback reason and output size",
        )
    )

    result: list[dict[str, str]] = []
    for scope, passed, reason in checks:
        for gate in ("G1", "G3"):
            result.append(
                dashboard_row(
                    gate,
                    f"P0_COVERAGE/{scope}",
                    "SECURE/B0",
                    "frozen_matrix_coverage",
                    "1" if passed else "0",
                    "",
                    "",
                    "0",
                    passed,
                    reason,
                )
            )
    return result


def paired_values(
    variants: dict[str, dict[int, dict[str, str]]], variant: str, field: str
) -> tuple[list[float], list[float]]:
    repetitions = sorted(variants["B0"])
    baseline = [finite_number(variants["B0"][rep], field) for rep in repetitions]
    candidate = [finite_number(variants[variant][rep], field) for rep in repetitions]
    return baseline, candidate


def dashboard_row(
    gate: str,
    scope: str,
    variant: str,
    metric: str,
    point: float | str,
    lower: float | str,
    upper: float | str,
    epsilon: float | str,
    passed: bool,
    reason: str,
) -> dict[str, str]:
    def rendered(value: float | str) -> str:
        if isinstance(value, str):
            return value
        if math.isinf(value):
            return "inf"
        return f"{value:.9f}"

    return {
        "gate": gate,
        "scope": scope,
        "variant": variant,
        "metric": metric,
        "point": rendered(point),
        "ci_lower": rendered(lower),
        "ci_upper": rendered(upper),
        "epsilon": rendered(epsilon),
        "status": "PASS" if passed else "FAIL",
        "reason": reason,
    }


def noise_epsilon(
    grouped: dict[tuple[str, ...], dict[str, dict[int, dict[str, str]]]],
    samples: int,
    seed: int,
) -> tuple[float, list[dict[str, str]]]:
    epsilon = 0.0
    rows: list[dict[str, str]] = []
    for key, variants in sorted(grouped.items()):
        baseline, repeat = paired_values(variants, "B0_REPEAT", "qps")
        point, lower, upper = paired_bootstrap_ratio(
            baseline,
            repeat,
            samples,
            stable_seed(seed, "epsilon", *key),
        )
        local = max(abs(point - 1.0), abs(lower - 1.0), abs(upper - 1.0))
        epsilon = max(epsilon, local)
        rows.append(
            dashboard_row(
                "NOISE",
                workload_label(key),
                "B0_REPEAT/B0",
                "qps_ratio",
                point,
                lower,
                upper,
                local,
                local <= 0.01,
                "paired B0 repeat bootstrap envelope must be <= 1%",
            )
        )
    return epsilon, rows


def performance_rows(
    grouped: dict[tuple[str, ...], dict[str, dict[int, dict[str, str]]]],
    epsilon: float,
    samples: int,
    seed: int,
) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    environment_valid = epsilon <= 0.01
    for key, variants in sorted(grouped.items()):
        scope = workload_label(key)
        for variant in ("BOFF", "SECURE"):
            baseline, candidate = paired_values(variants, variant, "qps")
            point, lower, upper = paired_bootstrap_ratio(
                baseline,
                candidate,
                samples,
                stable_seed(seed, "G1", variant, "qps", *key),
            )
            passed = environment_valid and point >= 1.0 and lower >= 1.0 - epsilon
            rows.append(
                dashboard_row(
                    "G1",
                    scope,
                    f"{variant}/B0",
                    "qps_ratio",
                    point,
                    lower,
                    upper,
                    epsilon,
                    passed,
                    "median >= 1 and paired CI lower >= 1-epsilon; noise must be valid",
                )
            )
            for metric in ("p95_latency_nanos", "p99_latency_nanos"):
                baseline, candidate = paired_values(variants, variant, metric)
                point, lower, upper = paired_bootstrap_ratio(
                    baseline,
                    candidate,
                    samples,
                    stable_seed(seed, "G1", variant, metric, *key),
                )
                passed = environment_valid and point <= 1.0 + epsilon and upper <= 1.0 + epsilon
                rows.append(
                    dashboard_row(
                        "G1",
                        scope,
                        f"{variant}/B0",
                        f"{metric}_ratio",
                        point,
                        lower,
                        upper,
                        epsilon,
                        passed,
                        "latency point and paired CI upper must be <= 1+epsilon",
                    )
                )
            for metric in (
                "rss_bytes",
                "peak_heap_bytes",
                "peak_old_gen_bytes",
                "allocated_bytes_per_query",
                "direct_buffer_bytes",
            ):
                baseline, candidate = paired_values(variants, variant, metric)
                point, lower, upper = paired_bootstrap_ratio(
                    baseline,
                    candidate,
                    samples,
                    stable_seed(seed, "G3", variant, metric, *key),
                )
                passed = environment_valid and point <= 1.0 and upper <= 1.0 + epsilon
                rows.append(
                    dashboard_row(
                        "G3",
                        scope,
                        f"{variant}/B0",
                        f"{metric}_ratio",
                        point,
                        lower,
                        upper,
                        epsilon,
                        passed,
                        "memory point <= 1 and paired CI upper <= 1+epsilon",
                    )
                )
    return rows


def payload_rows(b0_path: Path, secure_path: Path) -> list[dict[str, str]]:
    b0_required = {
        "baseline",
        "encoding",
        "data_type",
        "distribution",
        "logical_values",
        "logical_raw_bytes",
        "encoded_plaintext_bytes",
        "c_payload",
        "payload_sha256",
    }
    secure_required = {
        "encoding",
        "data_type",
        "distribution",
        "value_count",
        "logical_raw_bytes",
        "encoded_plaintext_bytes",
        "c_payload",
        "payload_sha256",
        "decoded_values",
    }
    b0_rows = read_csv(b0_path, b0_required)
    secure_rows = read_csv(secure_path, secure_required)
    baseline: dict[tuple[str, str, str], dict[str, str]] = {}
    for row in b0_rows:
        key = (row["encoding"], row["data_type"], row["distribution"])
        if key in baseline:
            raise EvidenceError(f"duplicate B0 payload key: {key}")
        baseline[key] = row
    secure: dict[tuple[str, str, str], list[dict[str, str]]] = {}
    for row in secure_rows:
        secure.setdefault(
            (row["encoding"], row["data_type"], row["distribution"]), []
        ).append(row)
    if set(baseline) != set(secure):
        raise EvidenceError(
            f"payload key mismatch: B0={sorted(baseline)}, secure={sorted(secure)}"
        )

    result: list[dict[str, str]] = []
    for key in sorted(baseline):
        reference = baseline[key]
        reference_bytes = int(reference["encoded_plaintext_bytes"])
        reference_ratio = float(reference["c_payload"])
        reference_hash = reference["payload_sha256"].lower()
        checks = []
        for candidate in secure[key]:
            checks.append(
                int(candidate["value_count"]) == int(reference["logical_values"])
                and int(candidate["decoded_values"]) == int(reference["logical_values"])
                and int(candidate["logical_raw_bytes"]) == int(reference["logical_raw_bytes"])
                and int(candidate["encoded_plaintext_bytes"]) == reference_bytes
                and candidate["payload_sha256"].lower() == reference_hash
                and float(candidate["c_payload"]) >= reference_ratio
            )
        passed = bool(checks) and all(checks)
        result.append(
            dashboard_row(
                "G2",
                "/".join(key),
                "SECURE/B0",
                "encoded_plaintext_byte_identity",
                ratio(float(secure[key][0]["c_payload"]), reference_ratio),
                "",
                "",
                "",
                passed,
                "value count, raw bytes, encoded length, SHA-256 and C_payload must match",
            )
        )
    return result


def ablation_rows(
    grouped: dict[tuple[str, ...], dict[str, dict[int, dict[str, str]]]],
    samples: int,
    seed: int,
) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    for key, variants in sorted(grouped.items()):
        scope = workload_label(key)
        for variant in ("BPAGE", "BSEG_ALL", "BSEG_SELECT_MATERIALIZE", "SECURE"):
            for metric in (
                "qps",
                "allocated_bytes_per_query",
                "authenticated_bytes_opened",
                "segments_opened",
            ):
                baseline, candidate = paired_values(variants, variant, metric)
                point, lower, upper = paired_bootstrap_ratio(
                    baseline,
                    candidate,
                    samples,
                    stable_seed(seed, "ABLATION", variant, metric, *key),
                )
                row = dashboard_row(
                    "ABLATION",
                    scope,
                    f"{variant}/B0",
                    f"{metric}_ratio",
                    point,
                    lower,
                    upper,
                    "",
                    True,
                    "report-only controlled ablation",
                )
                row["status"] = "REPORTED"
                rows.append(row)
    return rows


def storage_rows(rows: list[dict[str, str]]) -> list[dict[str, str]]:
    unique: dict[tuple[str, int, tuple[str, ...]], dict[str, str]] = {}
    for row in rows:
        key = tuple(row[name] for name in DATASET_FIELDS)
        run = (row["variant"], int(row["repetition"]), key)
        if run in unique:
            previous = unique[run]
            if (previous["file_bytes"], previous["logical_raw_bytes"]) != (
                row["file_bytes"],
                row["logical_raw_bytes"],
            ):
                raise EvidenceError(f"inconsistent file size for {'/'.join(key)}")
        else:
            unique[run] = row
    grouped: dict[tuple[str, ...], dict[str, list[dict[str, str]]]] = {}
    for (variant, _repetition, key), row in unique.items():
        grouped.setdefault(key, {}).setdefault(variant, []).append(row)
    result: list[dict[str, str]] = []
    for key, variants in sorted(grouped.items()):
        reported_variants = (
            "BOFF",
            "BPAGE",
            "BSEG_ALL",
            "BSEG_SELECT_MATERIALIZE",
            "SECURE",
        )
        if "B0" not in variants or any(value not in variants for value in reported_variants):
            raise EvidenceError(f"storage rows missing variants for {'/'.join(key)}")
        baseline_bytes = median([finite_number(row, "file_bytes") for row in variants["B0"]])
        logical_bytes = median(
            [finite_number(row, "logical_raw_bytes") for row in variants["B0"]]
        )
        for baseline_row in variants["B0"]:
            if abs(finite_number(baseline_row, "storage_amplification") - 1.0) > 1e-9:
                raise EvidenceError(f"invalid B0 storage amplification for {'/'.join(key)}")
        for variant in reported_variants:
            candidate_bytes = median(
                [finite_number(row, "file_bytes") for row in variants[variant]]
            )
            expected_amplification = ratio(candidate_bytes, baseline_bytes)
            for candidate_row in variants[variant]:
                reported = finite_number(candidate_row, "storage_amplification")
                if abs(reported - expected_amplification) > 1e-6:
                    raise EvidenceError(
                        f"invalid storage amplification for {variant}/{'/'.join(key)}"
                    )
            result.append(
                dashboard_row(
                    "STORAGE",
                    "/".join(key),
                    f"{variant}/B0",
                    "storage_amplification",
                    expected_amplification,
                    "",
                    "",
                    "",
                    True,
                    f"report-only: C_file_B0={ratio(logical_bytes, baseline_bytes):.9f}; "
                    f"C_file_{variant}={ratio(logical_bytes, candidate_bytes):.9f}",
                )
            )
    return result


def is_sha256(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(character in "0123456789abcdefABCDEF" for character in value)
    )


def g4_rows(path: Path | None, expected_artifact_identity: str) -> list[dict[str, str]]:
    evidence: dict[str, dict[str, str]] = {}
    manifest_failures: list[str] = []
    if path is not None and path.is_file():
        try:
            value = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            raise EvidenceError(f"invalid G4 evidence JSON: {error}") from error
        if value.get("format") != "CCDB-M8-G4-2":
            manifest_failures.append("G4 evidence format must be CCDB-M8-G4-2")
        if value.get("artifact_identity") != expected_artifact_identity:
            manifest_failures.append("G4 evidence is not bound to the measured final artifact")
        completed_utc = value.get("completed_utc")
        if not isinstance(completed_utc, str) or not completed_utc.endswith("Z"):
            manifest_failures.append("G4 evidence requires a UTC completion timestamp")
        checks = value.get("checks")
        if not isinstance(checks, list):
            raise EvidenceError("G4 evidence checks must be an array")
        for item in checks:
            if not isinstance(item, dict) or not isinstance(item.get("id"), str):
                raise EvidenceError("malformed G4 evidence check")
            identifier = item["id"]
            if identifier not in G4_REQUIRED:
                raise EvidenceError(f"unknown G4 evidence check: {identifier}")
            if identifier in evidence:
                raise EvidenceError(f"duplicate G4 evidence check: {identifier}")
            evidence[identifier] = item
    rows: list[dict[str, str]] = []
    for check in G4_REQUIRED:
        item = evidence.get(check)
        failures = list(manifest_failures)
        if item is None:
            failures.append("missing G4 evidence")
        else:
            if item.get("status") != "PASS":
                failures.append("status is not PASS")
            if not isinstance(item.get("evidence"), str) or not item["evidence"].strip():
                failures.append("missing reviewable evidence location")
            if not is_sha256(item.get("evidence_sha256")):
                failures.append("missing or invalid evidence SHA-256")
            if check == "bounded_parser_and_coverage_guided_fuzz":
                fuzz = item.get("coverage_guided_fuzz")
                if not isinstance(fuzz, dict):
                    failures.append("missing coverage-guided fuzz campaign metadata")
                else:
                    for name in ("engine", "target"):
                        if not isinstance(fuzz.get(name), str) or not fuzz[name].strip():
                            failures.append(f"missing fuzz {name}")
                    sanitizers = fuzz.get("sanitizers")
                    if not isinstance(sanitizers, list) or not sanitizers or not all(
                        isinstance(value, str) and value.strip() for value in sanitizers
                    ):
                        failures.append("missing fuzz sanitizer list")
                    for name in ("duration_seconds", "executions"):
                        value = fuzz.get(name)
                        if not isinstance(value, (int, float)) or isinstance(value, bool) or value <= 0:
                            failures.append(f"fuzz {name} must be positive")
                    if fuzz.get("unresolved_crashes") != 0:
                        failures.append("coverage-guided fuzz has unresolved crashes")
                    for name in ("corpus_sha256", "coverage_report_sha256"):
                        if not is_sha256(fuzz.get(name)):
                            failures.append(f"missing or invalid fuzz {name}")
                    reproducers = fuzz.get("crash_reproducer_sha256")
                    if not isinstance(reproducers, list) or not all(
                        is_sha256(value) for value in reproducers
                    ):
                        failures.append("invalid fuzz crash reproducer hashes")
            if check == "independent_human_security_review":
                review = item.get("independent_review")
                if not isinstance(review, dict):
                    failures.append("missing independent-review metadata")
                else:
                    for name in (
                        "reviewer_name",
                        "reviewer_affiliation",
                        "independence_statement",
                        "review_completed_utc",
                    ):
                        if not isinstance(review.get(name), str) or not review[name].strip():
                            failures.append(f"missing independent review {name}")
                    if not is_sha256(review.get("report_sha256")):
                        failures.append("missing or invalid independent review report SHA-256")
        passed = not failures
        rows.append(
            dashboard_row(
                "G4",
                check,
                "SECURE",
                "absolute_security_check",
                "",
                "",
                "",
                "0",
                passed,
                item["evidence"] if passed else "; ".join(failures),
            )
        )
    return rows


def write_dashboard(rows: list[dict[str, str]], csv_path: Path, markdown_path: Path) -> None:
    fields = (
        "gate",
        "scope",
        "variant",
        "metric",
        "point",
        "ci_lower",
        "ci_upper",
        "epsilon",
        "status",
        "reason",
    )
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    with csv_path.open("w", newline="", encoding="utf-8") as output:
        writer = csv.DictWriter(output, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)

    summaries: list[tuple[str, str, int, int]] = []
    for gate in ("NOISE", "G1", "G2", "G3", "G4", "ABLATION", "STORAGE"):
        selected = [row for row in rows if row["gate"] == gate]
        failures = sum(row["status"] != "PASS" for row in selected)
        status = "PASS" if selected and failures == 0 else "FAIL"
        if gate in ("ABLATION", "STORAGE"):
            status = "REPORTED"
            failures = 0
        summaries.append((gate, status, len(selected), failures))
    overall = "PASS" if all(status == "PASS" for gate, status, _, _ in summaries if gate not in ("ABLATION", "STORAGE")) else "FAIL"
    lines = [
        "# CCDB M8 four-gate dashboard",
        "",
        f"Overall: **{overall}**",
        "",
        "| Gate | Status | Rows | Failures |",
        "| --- | --- | ---: | ---: |",
    ]
    lines.extend(f"| {gate} | {status} | {count} | {failures} |" for gate, status, count, failures in summaries)
    lines.extend(
        [
            "",
            "Every detailed workload row, confidence interval, storage ratio and failure reason is in "
            f"`{csv_path.name}`. Missing evidence is FAIL. ABLATION is report-only. STORAGE is "
            "report-only unless G2b is explicitly activated.",
            "",
        ]
    )
    markdown_path.parent.mkdir(parents=True, exist_ok=True)
    markdown_path.write_text("\n".join(lines), encoding="utf-8")


def main() -> int:
    arguments = parse_args()
    if arguments.min_repetitions < 10:
        raise EvidenceError("min-repetitions cannot be below the frozen minimum of 10")
    if arguments.bootstrap_samples < 1000:
        raise EvidenceError("bootstrap-samples must be at least 1000")
    system_rows = read_csv(arguments.system_csv, SYSTEM_REQUIRED)
    grouped = validate_system(system_rows, arguments.min_repetitions)
    validate_full_profile_coverage(system_rows)
    epsilon, dashboard = noise_epsilon(grouped, arguments.bootstrap_samples, arguments.seed)
    dashboard.extend(
        performance_rows(
            grouped,
            epsilon,
            arguments.bootstrap_samples,
            arguments.seed,
        )
    )
    dashboard.extend(payload_rows(arguments.payload_b0, arguments.payload_secure))
    dashboard.extend(ablation_rows(grouped, arguments.bootstrap_samples, arguments.seed))
    dashboard.extend(storage_rows(system_rows))
    final_identities = {
        row["final_tree_identity"]
        for row in system_rows
        if row["variant"] not in ("B0", "B0_REPEAT")
    }
    if len(final_identities) != 1:
        raise EvidenceError(f"expected one final artifact identity, found {sorted(final_identities)}")
    dashboard.extend(g4_rows(arguments.g4_json, next(iter(final_identities))))
    write_dashboard(dashboard, arguments.output_csv, arguments.output_md)
    failed = any(row["status"] == "FAIL" for row in dashboard)
    return 0 if arguments.allow_fail or not failed else 2


if __name__ == "__main__":
    try:
        sys.exit(main())
    except EvidenceError as error:
        print(f"M8 evidence rejected: {error}", file=sys.stderr)
        sys.exit(3)
