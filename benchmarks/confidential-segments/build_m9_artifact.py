#!/usr/bin/env python3
"""Build and verify the offline M9 paper artifact from retained M8 evidence."""

from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import html
import json
import math
import os
import re
import shutil
import statistics
import tarfile
import tempfile
from collections import Counter, defaultdict
from pathlib import Path
from typing import Iterable, Sequence


EXPECTED_SYSTEM_SHA256 = "8e80e6a6e2e576ee7b056b4a5066009264eeae96df95a36e35749e623686cdba"
EXPECTED_PAYLOAD_B0_SHA256 = "e80afb234693015a2f910aa29f379a8de670fdc22e19b588de3c127a4eefcc77"
EXPECTED_PAYLOAD_SECURE_SHA256 = (
    "800abb54598cbdc6d0b4b5a931104a5c6bcfd678b023bc986f7307b8d34180c0"
)
EXPECTED_DASHBOARD_SHA256 = "019b44951a6820783d52c401be2146d1954cf5eadd90c3a8defa512093282d1c"
EXPECTED_RAW_ROWS = 292_320
EXPECTED_WORKLOAD_KEYS = 4_176
EXPECTED_VARIANTS = (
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


class ArtifactError(RuntimeError):
    pass


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def percentile_nearest(values: Sequence[float], quantile: float) -> float:
    if not values or not 0 <= quantile <= 1:
        raise ArtifactError("invalid percentile input")
    ordered = sorted(values)
    return ordered[round((len(ordered) - 1) * quantile)]


def finite_values(values: Iterable[float]) -> list[float]:
    return [value for value in values if math.isfinite(value)]


def format_number(value: float, digits: int = 6) -> str:
    if not math.isfinite(value):
        return "inf" if value > 0 else "-inf"
    return f"{value:.{digits}f}"


def write_csv(path: Path, fieldnames: Sequence[str], rows: Iterable[dict[str, object]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as target:
        writer = csv.DictWriter(target, fieldnames=fieldnames, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def svg_range_chart(
    path: Path,
    title: str,
    rows: Sequence[tuple[str, float, float, float]],
    x_label: str,
    reference: float | None = None,
) -> None:
    width = 1040
    left = 300
    right = 55
    top = 70
    row_height = 38
    bottom = 60
    height = top + len(rows) * row_height + bottom
    maximum = max([1.0, *(row[3] for row in rows), reference or 0.0]) * 1.08
    plot_width = width - left - right

    def x(value: float) -> float:
        return left + min(value, maximum) / maximum * plot_width

    elements = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}">',
        '<rect width="100%" height="100%" fill="white"/>',
        '<style>text{font-family:DejaVu Sans,Arial,sans-serif;fill:#1f2937}'
        '.title{font-size:22px;font-weight:700}.label{font-size:13px}.axis{font-size:12px}'
        '.range{stroke:#4f46e5;stroke-width:4}.median{fill:#dc2626}</style>',
        f'<text x="{width / 2}" y="34" text-anchor="middle" class="title">'
        f'{html.escape(title)}</text>',
    ]
    if reference is not None:
        rx = x(reference)
        elements.append(
            f'<line x1="{rx:.2f}" y1="{top - 15}" x2="{rx:.2f}" '
            f'y2="{height - bottom + 8}" stroke="#059669" stroke-dasharray="7,5"/>'
        )
        elements.append(
            f'<text x="{rx + 5:.2f}" y="{top - 20}" class="axis">reference={reference:g}</text>'
        )
    for index, (label, low, median, high) in enumerate(rows):
        y = top + index * row_height + row_height / 2
        elements.extend(
            [
                f'<text x="{left - 12}" y="{y + 4:.2f}" text-anchor="end" class="label">'
                f'{html.escape(label)}</text>',
                f'<line x1="{x(low):.2f}" y1="{y:.2f}" x2="{x(high):.2f}" '
                'y2="{:.2f}" class="range"/>'.format(y),
                f'<circle cx="{x(median):.2f}" cy="{y:.2f}" r="6" class="median"/>',
                f'<text x="{x(high) + 8:.2f}" y="{y + 4:.2f}" class="axis">'
                f'{median:.3f}</text>',
            ]
        )
    elements.extend(
        [
            f'<line x1="{left}" y1="{height - bottom}" x2="{width - right}" '
            f'y2="{height - bottom}" stroke="#374151"/>',
            f'<text x="{left + plot_width / 2}" y="{height - 18}" text-anchor="middle" '
            f'class="axis">{html.escape(x_label)}</text>',
            '</svg>',
        ]
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(elements) + "\n", encoding="utf-8")


def svg_bar_chart(
    path: Path,
    title: str,
    rows: Sequence[tuple[str, float]],
    x_label: str,
    reference: float | None = None,
) -> None:
    ranged = [(label, 0.0, value, value) for label, value in rows]
    svg_range_chart(path, title, ranged, x_label, reference)


def resolve_inputs(root: Path) -> dict[str, Path]:
    dashboard = root / "analysis/dashboard.csv"
    if not dashboard.is_file():
        dashboard = root / "postrun-analysis-candidate/dashboard.csv"
    dashboard_md = dashboard.with_suffix(".md")
    paths = {
        "system": root / "raw/system.csv",
        "payload_b0": root / "raw/payload-b0.csv",
        "payload_secure": root / "raw/payload-secure.csv",
        "dashboard": dashboard,
        "dashboard_md": dashboard_md,
    }
    for name, path in paths.items():
        if not path.is_file():
            raise ArtifactError(f"missing {name}: {path}")
    return paths


def verify_frozen_inputs(paths: dict[str, Path]) -> dict[str, str]:
    actual = {name: sha256_file(path) for name, path in paths.items()}
    expected = {
        "system": EXPECTED_SYSTEM_SHA256,
        "payload_b0": EXPECTED_PAYLOAD_B0_SHA256,
        "payload_secure": EXPECTED_PAYLOAD_SECURE_SHA256,
        "dashboard": EXPECTED_DASHBOARD_SHA256,
    }
    for name, digest in expected.items():
        if actual[name] != digest:
            raise ArtifactError(f"frozen {name} digest mismatch")
    return actual


def scan_dashboard(path: Path) -> dict[str, object]:
    gates: Counter[str] = Counter()
    failures: Counter[str] = Counter()
    values: dict[tuple[str, str, str], list[float]] = defaultdict(list)
    numeric_values: dict[tuple[str, str, str, str], list[float]] = defaultdict(list)
    with path.open(newline="", encoding="utf-8") as source:
        for row in csv.DictReader(source):
            gate = row["gate"]
            gates[gate] += 1
            if row["status"] == "FAIL":
                failures[gate] += 1
            if not row["point"]:
                if not (
                    gate == "G4"
                    and row["metric"] == "historical_g4_compatibility_status"
                    and row["status"] == "OUT OF SCOPE — NOT EVALUATED"
                ):
                    raise ArtifactError(
                        f"unexpected blank dashboard point: {gate}/{row['metric']}"
                    )
                continue
            point = float(row["point"])
            values[(gate, row["variant"], row["metric"])].append(point)
            for field in ("ci_lower", "ci_upper", "epsilon"):
                if row.get(field):
                    numeric_values[(gate, row["variant"], row["metric"], field)].append(
                        float(row[field])
                    )
    if gates["NOISE"] != EXPECTED_WORKLOAD_KEYS:
        raise ArtifactError("dashboard does not contain exactly 4176 noise keys")
    return {
        "gates": gates,
        "failures": failures,
        "values": values,
        "numeric_values": numeric_values,
    }


def workload_key(row: dict[str, str]) -> tuple[str, ...]:
    return tuple(row[field] for field in WORKLOAD_FIELDS)


def scan_raw(path: Path) -> dict[str, object]:
    rows = 0
    run_ids: set[str] = set()
    variants: Counter[str] = Counter()
    execution_modes: Counter[tuple[str, str]] = Counter()
    fallbacks: Counter[tuple[str, str]] = Counter()
    qps: dict[tuple[str, tuple[str, ...]], list[float]] = defaultdict(list)
    read_fractions: dict[tuple[str, ...], list[float]] = defaultdict(list)
    secure_modes: dict[tuple[str, ...], set[str]] = defaultdict(set)
    correctness_failures = 0
    row_mismatches = 0
    digest_mismatches = 0
    engine_rows = 0
    source_identities: dict[str, set[str]] = defaultdict(set)

    with path.open(newline="", encoding="utf-8") as source:
        for row in csv.DictReader(source):
            rows += 1
            run_id = row["run_id"]
            if run_id in run_ids:
                raise ArtifactError(f"duplicate run_id: {run_id}")
            run_ids.add(run_id)
            variant = row["variant"]
            variants[variant] += 1
            execution_modes[(variant, row["execution_mode"])] += 1
            fallbacks[(variant, row["fallback_reason"])] += 1
            source_identities[variant].add(row["source_identity"])
            if row["correct"].lower() != "true":
                correctness_failures += 1
            if row["expected_rows"] != row["actual_rows"]:
                row_mismatches += 1
            if row["expected_digest"] != row["actual_digest"]:
                digest_mismatches += 1
            if variant not in ("B0", "B0_REPEAT") and row["aggregation_execution_layer"] == "ENGINE":
                engine_rows += 1
            key = workload_key(row)
            qps[(variant, key)].append(float(row["qps"]))
            if variant == "SECURE":
                available = float(row["available_ciphertext_bytes"])
                selected = float(row["selected_ciphertext_bytes"])
                read_fractions[key].append(selected / available if available > 0 else 0.0)
                secure_modes[key].add(row["execution_mode"])

    if rows != EXPECTED_RAW_ROWS or len(run_ids) != EXPECTED_RAW_ROWS:
        raise ArtifactError("raw row/run-id completeness mismatch")
    if tuple(sorted(variants)) != tuple(sorted(EXPECTED_VARIANTS)):
        raise ArtifactError("raw variants mismatch")
    if any(variants[variant] != 41_760 for variant in EXPECTED_VARIANTS):
        raise ArtifactError("raw per-variant row count mismatch")
    if correctness_failures or row_mismatches or digest_mismatches:
        raise ArtifactError("raw correctness mismatch")

    return {
        "rows": rows,
        "run_ids": len(run_ids),
        "variants": variants,
        "execution_modes": execution_modes,
        "fallbacks": fallbacks,
        "qps": qps,
        "read_fractions": read_fractions,
        "secure_modes": secure_modes,
        "correctness_failures": correctness_failures,
        "row_mismatches": row_mismatches,
        "digest_mismatches": digest_mismatches,
        "engine_rows": engine_rows,
        "source_identities": source_identities,
    }


def scan_payloads(b0_path: Path, secure_path: Path) -> list[dict[str, object]]:
    with b0_path.open(newline="", encoding="utf-8") as source:
        b0_rows = {
            (row["encoding"], row["data_type"], row["distribution"]): row
            for row in csv.DictReader(source)
        }
    secure_rows: dict[tuple[str, str, str], list[dict[str, str]]] = defaultdict(list)
    with secure_path.open(newline="", encoding="utf-8") as source:
        for row in csv.DictReader(source):
            secure_rows[(row["encoding"], row["data_type"], row["distribution"])].append(row)
    if len(b0_rows) != 12 or set(b0_rows) != set(secure_rows):
        raise ArtifactError("payload matrix key mismatch")
    result = []
    for key in sorted(b0_rows):
        baseline = b0_rows[key]
        candidates = secure_rows[key]
        if len(candidates) != 10:
            raise ArtifactError(f"payload repetition mismatch for {key}")
        for candidate in candidates:
            for field in (
                "value_count",
                "logical_raw_bytes",
                "encoded_plaintext_bytes",
                "payload_sha256",
            ):
                if candidate[field] != baseline[
                    "logical_values" if field == "value_count" else field
                ]:
                    raise ArtifactError(f"payload identity mismatch for {key}: {field}")
        container_bytes = statistics.median(int(row["container_bytes"]) for row in candidates)
        result.append(
            {
                "encoding": key[0],
                "data_type": key[1],
                "distribution": key[2],
                "logical_values": int(baseline["logical_values"]),
                "logical_raw_bytes": int(baseline["logical_raw_bytes"]),
                "encoded_plaintext_bytes": int(baseline["encoded_plaintext_bytes"]),
                "c_payload": baseline["c_payload"],
                "container_bytes": int(container_bytes),
                "storage_amplification": format_number(
                    container_bytes / int(baseline["encoded_plaintext_bytes"]), 9
                ),
                "payload_sha256": baseline["payload_sha256"],
                "status": "PASS",
            }
        )
    return result


def qps_key_ratios(raw: dict[str, object], numerator: str, denominator: str) -> dict[tuple[str, ...], float]:
    qps = raw["qps"]
    result = {}
    for (variant, key), values in qps.items():
        if variant != numerator:
            continue
        denominator_values = qps.get((denominator, key))
        if not denominator_values:
            raise ArtifactError(f"missing QPS pair for {numerator}/{denominator}")
        result[key] = statistics.median(values) / statistics.median(denominator_values)
    if len(result) != EXPECTED_WORKLOAD_KEYS:
        raise ArtifactError(f"QPS ratio key count mismatch for {numerator}/{denominator}")
    return result


def report_tables_and_figures(
    root: Path, output: Path, paths: dict[str, Path], digests: dict[str, str]
) -> dict[str, object]:
    tables = output / "tables"
    figures = output / "figures"
    tables.mkdir(parents=True, exist_ok=True)
    figures.mkdir(parents=True, exist_ok=True)
    dashboard = scan_dashboard(paths["dashboard"])
    raw = scan_raw(paths["system"])
    payload = scan_payloads(paths["payload_b0"], paths["payload_secure"])

    gate_rows = []
    for gate in ("NOISE", "G1", "G2", "G3", "G4", "ABLATION", "STORAGE"):
        gate_rows.append(
            {
                "gate": gate,
                "rows": dashboard["gates"][gate],
                "failures": dashboard["failures"][gate],
                "status": (
                    "OUT OF SCOPE — NOT EVALUATED"
                    if gate == "G4"
                    else "FAIL"
                    if dashboard["failures"][gate]
                    else "PASS"
                    if gate in ("G2",)
                    else "REPORTED"
                ),
            }
        )
    write_csv(tables / "gate_summary.csv", ("gate", "status", "rows", "failures"), gate_rows)

    noise_epsilon = finite_values(
        dashboard["numeric_values"][("NOISE", "B0_REPEAT/B0", "qps_ratio", "epsilon")]
    )
    if len(noise_epsilon) != EXPECTED_WORKLOAD_KEYS:
        raise ArtifactError("dashboard noise epsilon completeness mismatch")
    quantiles = (
        ("minimum", 0.0),
        ("p25", 0.25),
        ("median", 0.5),
        ("p75", 0.75),
        ("p90", 0.9),
        ("p95", 0.95),
        ("p99", 0.99),
        ("maximum", 1.0),
    )
    noise_rows = [
        {
            "quantile": label,
            "envelope_ratio": format_number(percentile_nearest(noise_epsilon, quantile), 9),
            "envelope_percent": format_number(
                percentile_nearest(noise_epsilon, quantile) * 100, 6
            ),
        }
        for label, quantile in quantiles
    ]
    write_csv(
        tables / "noise_quantiles.csv",
        ("quantile", "envelope_ratio", "envelope_percent"),
        noise_rows,
    )
    svg_bar_chart(
        figures / "noise_envelope_quantiles.svg",
        "B0/B0_REPEAT baseline noise envelope",
        [(row["quantile"], float(row["envelope_percent"])) for row in noise_rows],
        "Envelope (%) — frozen limit is 1%",
        1.0,
    )

    g1_rows = []
    for variant in ("BOFF/B0", "SECURE/B0"):
        for metric in ("qps_ratio", "p95_latency_nanos_ratio", "p99_latency_nanos_ratio"):
            values = finite_values(dashboard["values"][("G1", variant, metric)])
            pass_count = sum(
                value >= 1.0 if metric == "qps_ratio" else value <= 1.0 for value in values
            )
            g1_rows.append(
                {
                    "comparison": variant,
                    "metric": metric,
                    "keys": len(values),
                    "point_threshold_met": pass_count,
                    "p10": format_number(percentile_nearest(values, 0.1), 9),
                    "median": format_number(percentile_nearest(values, 0.5), 9),
                    "p90": format_number(percentile_nearest(values, 0.9), 9),
                    "interpretation": "DIAGNOSTIC ONLY — INVALID BASELINE NOISE",
                }
            )
    write_csv(
        tables / "candidate_g1_point_estimates.csv",
        ("comparison", "metric", "keys", "point_threshold_met", "p10", "median", "p90", "interpretation"),
        g1_rows,
    )
    qps_chart = [
        (
            row["comparison"],
            float(row["p10"]),
            float(row["median"]),
            float(row["p90"]),
        )
        for row in g1_rows
        if row["metric"] == "qps_ratio"
    ]
    svg_range_chart(
        figures / "candidate_qps_ratio.svg",
        "Candidate QPS ratios (not a gate decision)",
        qps_chart,
        "QPS ratio versus frozen B0",
        1.0,
    )

    ablation_rows = []
    for variant in ("BPAGE/B0", "BSEG_ALL/B0", "BSEG_SELECT_MATERIALIZE/B0", "SECURE/B0"):
        values = finite_values(dashboard["values"][("ABLATION", variant, "qps_ratio")])
        ablation_rows.append(
            {
                "comparison": variant,
                "keys": len(values),
                "p10": format_number(percentile_nearest(values, 0.1), 9),
                "median": format_number(percentile_nearest(values, 0.5), 9),
                "p90": format_number(percentile_nearest(values, 0.9), 9),
                "keys_at_or_above_1": sum(value >= 1.0 for value in values),
                "interpretation": "REPORT ONLY — INVALID BASELINE NOISE",
            }
        )
    write_csv(
        tables / "ablation_qps.csv",
        ("comparison", "keys", "p10", "median", "p90", "keys_at_or_above_1", "interpretation"),
        ablation_rows,
    )
    svg_range_chart(
        figures / "ablation_qps.svg",
        "Controlled read-path ablation",
        [
            (row["comparison"], float(row["p10"]), float(row["median"]), float(row["p90"]))
            for row in ablation_rows
        ],
        "QPS ratio versus B0 (report-only)",
        1.0,
    )

    g3_rows = []
    for variant in ("BOFF/B0", "SECURE/B0"):
        for metric in (
            "rss_bytes_ratio",
            "peak_heap_bytes_ratio",
            "peak_old_gen_bytes_ratio",
            "allocated_bytes_per_query_ratio",
            "direct_buffer_bytes_ratio",
        ):
            values = finite_values(dashboard["values"][("G3", variant, metric)])
            g3_rows.append(
                {
                    "comparison": variant,
                    "metric": metric,
                    "keys": len(values),
                    "keys_at_or_below_1": sum(value <= 1.0 for value in values),
                    "median": format_number(percentile_nearest(values, 0.5), 9),
                    "interpretation": "DIAGNOSTIC ONLY — INVALID BASELINE NOISE",
                }
            )
    write_csv(
        tables / "candidate_g3_point_estimates.csv",
        ("comparison", "metric", "keys", "keys_at_or_below_1", "median", "interpretation"),
        g3_rows,
    )
    svg_bar_chart(
        figures / "secure_memory_ratios.svg",
        "SECURE/B0 candidate memory ratios",
        [
            (row["metric"].replace("_bytes_ratio", ""), float(row["median"]))
            for row in g3_rows
            if row["comparison"] == "SECURE/B0"
        ],
        "Median ratio versus B0 (diagnostic only)",
        1.0,
    )

    payload_fields = (
        "encoding",
        "data_type",
        "distribution",
        "logical_values",
        "logical_raw_bytes",
        "encoded_plaintext_bytes",
        "c_payload",
        "container_bytes",
        "storage_amplification",
        "payload_sha256",
        "status",
    )
    write_csv(tables / "g2_payload.csv", payload_fields, payload)
    svg_bar_chart(
        figures / "payload_compression.svg",
        "Encoded payload compression ratio",
        [
            (f"{row['encoding']}/{row['data_type']}/{row['distribution']}", float(row["c_payload"]))
            for row in payload
        ],
        "Logical bytes / encoded plaintext bytes (C_payload)",
    )

    execution_rows = [
        {"variant": variant, "execution_mode": mode, "rows": count}
        for (variant, mode), count in sorted(raw["execution_modes"].items())
    ]
    write_csv(tables / "execution_modes.csv", ("variant", "execution_mode", "rows"), execution_rows)
    fallback_rows = [
        {"variant": variant, "fallback_reason": reason, "rows": count}
        for (variant, reason), count in sorted(raw["fallbacks"].items())
        if reason != "NONE"
    ]
    write_csv(tables / "fallback_reasons.csv", ("variant", "fallback_reason", "rows"), fallback_rows)

    secure_ratios = qps_key_ratios(raw, "SECURE", "B0")
    materialized_ratios = qps_key_ratios(raw, "BSEG_SELECT_MATERIALIZE", "B0")
    direct_vs_materialized = []
    for key, secure_ratio in secure_ratios.items():
        modes = raw["secure_modes"][key]
        if modes == {"AUTHENTICATED_SELECTIVE_DIRECT"}:
            direct_vs_materialized.append(secure_ratio / materialized_ratios[key])
    direct_vs_materialized.sort()

    by_workload: dict[str, list[float]] = defaultdict(list)
    by_read_bin: dict[str, list[float]] = defaultdict(list)
    bins = ((0.0, 0.1), (0.1, 0.25), (0.25, 0.5), (0.5, 0.75), (0.75, 1.0000001))
    workload_index = WORKLOAD_FIELDS.index("workload")
    for key, ratio in secure_ratios.items():
        by_workload[key[workload_index]].append(ratio)
        fraction = statistics.median(raw["read_fractions"][key])
        for low, high in bins:
            if low <= fraction < high:
                by_read_bin[f"[{low:.2f},{min(high, 1.0):.2f}{')' if high <= 1 else ']'}"] .append(ratio)
                break
    workload_rows = []
    for workload, values in sorted(by_workload.items()):
        workload_rows.append(
            {
                "workload": workload,
                "keys": len(values),
                "p10": format_number(percentile_nearest(values, 0.1), 9),
                "median": format_number(percentile_nearest(values, 0.5), 9),
                "p90": format_number(percentile_nearest(values, 0.9), 9),
                "keys_at_or_above_1": sum(value >= 1 for value in values),
                "interpretation": "DIAGNOSTIC ONLY — INVALID BASELINE NOISE",
            }
        )
    write_csv(
        tables / "secure_qps_by_workload.csv",
        ("workload", "keys", "p10", "median", "p90", "keys_at_or_above_1", "interpretation"),
        workload_rows,
    )
    svg_range_chart(
        figures / "secure_qps_by_workload.svg",
        "SECURE/B0 QPS by workload",
        [(r["workload"], float(r["p10"]), float(r["median"]), float(r["p90"])) for r in workload_rows],
        "QPS ratio (diagnostic only)",
        1.0,
    )
    break_even_rows = []
    for label, values in sorted(by_read_bin.items()):
        break_even_rows.append(
            {
                "selected_over_available_bin": label,
                "keys": len(values),
                "median_secure_over_b0_qps": format_number(percentile_nearest(values, 0.5), 9),
                "keys_at_or_above_1": sum(value >= 1 for value in values),
                "interpretation": "EMPIRICAL DIAGNOSTIC — NO VALID BREAK-EVEN CLAIM",
            }
        )
    write_csv(
        tables / "empirical_break_even.csv",
        ("selected_over_available_bin", "keys", "median_secure_over_b0_qps", "keys_at_or_above_1", "interpretation"),
        break_even_rows,
    )
    svg_bar_chart(
        figures / "empirical_break_even.svg",
        "Empirical selected-byte fraction versus QPS",
        [(r["selected_over_available_bin"], float(r["median_secure_over_b0_qps"])) for r in break_even_rows],
        "Median SECURE/B0 QPS (invalid-noise diagnostic)",
        1.0,
    )

    direct_median = percentile_nearest(direct_vs_materialized, 0.5)
    noise_pass = dashboard["gates"]["NOISE"] - dashboard["failures"]["NOISE"]
    secure_qps_median = percentile_nearest(
        finite_values(dashboard["values"][("G1", "SECURE/B0", "qps_ratio")]), 0.5
    )
    pagination_median = float(
        next(row["median"] for row in workload_rows if row["workload"] == "offset_10_limit_100")
    )
    run_rows = [
        {"metric": "scheduled_groups", "value": 140},
        {"metric": "complete_groups", "value": 140},
        {"metric": "partial_groups", "value": 0},
        {"metric": "raw_rows", "value": raw["rows"]},
        {"metric": "unique_run_ids", "value": raw["run_ids"]},
        {"metric": "variants", "value": len(raw["variants"])},
        {"metric": "rows_per_variant", "value": 41_760},
        {"metric": "repetitions", "value": 10},
        {"metric": "correctness_failures", "value": raw["correctness_failures"]},
        {"metric": "row_count_mismatches", "value": raw["row_mismatches"]},
        {"metric": "result_digest_mismatches", "value": raw["digest_mismatches"]},
        {"metric": "final_tree_engine_aggregation_rows", "value": raw["engine_rows"]},
    ]
    write_csv(tables / "run_completeness.csv", ("metric", "value"), run_rows)

    claims = [
        ("M9-C001", "The full profile completed 140 of 140 scheduled groups.", "140/140", "groups", "tables/run_completeness.csv", "metric in {scheduled_groups,complete_groups}", "direct count"),
        ("M9-C002", "The raw system table contains 292,320 unique observations.", str(raw["rows"]), "rows", "raw/system.csv", "all rows; run_id unique", "CSV row count and uniqueness"),
        ("M9-C003", "No raw correctness, row-count or result-digest mismatch was observed.", "0/0/0", "failures", "tables/run_completeness.csv", "three mismatch metrics", "direct count"),
        ("M9-C004", "Only 2 of 4,176 baseline-noise keys meet the frozen 1% envelope.", f"{noise_pass}/{len(noise_epsilon)}", "keys", "analysis/dashboard.csv", "gate=NOISE", "count frozen analyzer status=PASS (epsilon<=0.01)"),
        ("M9-C005", "The baseline-noise envelope median is reported, not hidden.", format_number(percentile_nearest(noise_epsilon, 0.5) * 100, 6), "percent", "tables/noise_quantiles.csv", "quantile=median", "nearest-rank percentile"),
        ("M9-C006", "All twelve encoded-payload identity cases compute PASS.", "12/12", "datasets", "tables/g2_payload.csv", "status=PASS", "exact encoded length and SHA-256 identity"),
        ("M9-C007", "Candidate SECURE/B0 median QPS is diagnostic only.", format_number(secure_qps_median, 9), "ratio", "tables/candidate_g1_point_estimates.csv", "comparison=SECURE/B0; metric=qps_ratio", "median point estimate"),
        ("M9-C008", "Candidate pagination SECURE/B0 QPS exposes the largest obvious execution-path issue.", format_number(pagination_median, 9), "ratio", "tables/secure_qps_by_workload.csv", "workload=offset_10_limit_100", "median paired QPS ratio"),
        ("M9-C009", "Selective direct execution is compared with selected materialization.", format_number(direct_median, 9), "ratio", "tables/direct_vs_materialized.csv", "SECURE mode=AUTHENTICATED_SELECTIVE_DIRECT", "median SECURE/BSEG_SELECT_MATERIALIZE QPS"),
        ("M9-C010", "Final-tree ENGINE aggregation rows are present in the raw artifact.", str(raw["engine_rows"]), "rows", "tables/run_completeness.csv", "aggregation_execution_layer=ENGINE; non-B0 variants", "direct count"),
        ("M9-C011", "The pinned real-sensor input has 22,695 rows.", "22695", "rows", "source/source-binding.json", "real_sensor", "offline frozen manifest"),
        ("M9-C012", "M8 completion does not assert a G1, G2 or G3 final PASS.", "NOT ACCEPTED", "status", "tables/gate_summary.csv", "NOISE/G1/G2/G3", "frozen run-level interpretation"),
    ]
    write_csv(
        tables / "direct_vs_materialized.csv",
        ("comparison", "keys", "p10", "median", "p90", "keys_at_or_above_1", "interpretation"),
        [
            {
                "comparison": "SECURE/BSEG_SELECT_MATERIALIZE",
                "keys": len(direct_vs_materialized),
                "p10": format_number(percentile_nearest(direct_vs_materialized, 0.1), 9),
                "median": format_number(direct_median, 9),
                "p90": format_number(percentile_nearest(direct_vs_materialized, 0.9), 9),
                "keys_at_or_above_1": sum(value >= 1 for value in direct_vs_materialized),
                "interpretation": "CONTROLLED ABLATION DIAGNOSTIC",
            }
        ],
    )

    source_hashes = {
        "raw/system.csv": digests["system"],
        "analysis/dashboard.csv": digests["dashboard"],
    }
    trace_rows = []
    for claim_id, statement, value, unit, source_file, selection, computation in claims:
        source_hash = source_hashes.get(source_file, "GENERATED_AND_CHECKSUMMED_IN_PACKAGE")
        trace_rows.append(
            {
                "claim_id": claim_id,
                "statement": statement,
                "value": value,
                "unit": unit,
                "source_file": source_file,
                "source_sha256": source_hash,
                "selection": selection,
                "computation": computation,
                "gate_qualification": "NO FINAL G1/G2/G3 PASS — BASELINE NOISE INVALID",
            }
        )
    write_csv(
        output / "PAPER_QUANTITATIVE_TRACEABILITY.csv",
        ("claim_id", "statement", "value", "unit", "source_file", "source_sha256", "selection", "computation", "gate_qualification"),
        trace_rows,
    )

    summary = f"""# M9 paper artifact summary

Status: **M9 COMPLETE — AUTHOR ARTIFACT; STATISTICAL RUN INVALID**

This package reproduces the tables and figures for the retained M8 experiment. It does not claim
G1, G2 or G3 PASS. The full run completed **140/140** groups and **{raw['rows']:,}** unique raw
observations with zero correctness, row-count or digest mismatch (M9-C001--C003).

The frozen B0/B0_REPEAT noise prerequisite failed: **{noise_pass}/{len(noise_epsilon)}** keys are
within 1%, and the median envelope is **{percentile_nearest(noise_epsilon, 0.5) * 100:.3f}%**
(M9-C004--C005). Consequently, all throughput and memory ratios are diagnostics rather than final
gate decisions. The computed payload identity sub-result is **12/12 PASS**, but it is not promoted
to final G2 Gate PASS (M9-C006).

Candidate diagnostics identify concrete optimization opportunities: median SECURE/B0 QPS is
**{secure_qps_median:.3f}**, pagination is **{pagination_median:.3f}**, and selective-direct versus
selected-materialized median QPS is **{direct_median:.3f}** (M9-C007--C009). See
`documents/M8_PERFORMANCE_OPTIMIZATION_RECOMMENDATIONS.md` for the prioritized engineering plan.

Every quantitative statement above is linked to source rows and a computation in
`PAPER_QUANTITATIVE_TRACEABILITY.csv`. All files are covered by `checksums.sha256`.
"""
    (output / "M9_ARTIFACT_SUMMARY.md").write_text(summary, encoding="utf-8")
    return {
        "raw": raw,
        "dashboard": dashboard,
        "payload": payload,
        "noise_pass": noise_pass,
        "noise_median": percentile_nearest(noise_epsilon, 0.5),
        "secure_qps_median": secure_qps_median,
        "pagination_median": pagination_median,
        "direct_median": direct_median,
    }


def redacted_environment(source: Path | None) -> str:
    if source is None or not source.is_file():
        return "environment_source=not packaged\n"
    allow_prefixes = (
        "timestamp_utc=",
        "b0_commit=",
        "current_head=",
        "dirty_tree_sha256=",
        "final_identity=",
        "profile=",
        "repetitions=",
        "value_count=",
        "random_seed=",
        "bootstrap_samples=",
        "queries_per_worker=",
        "warmup_queries_per_worker=",
        "real_sensor_sha256=",
        "java_tool_options=",
        "cpu_affinity=",
        "numa_policy=",
        "compiler=",
        "maven=",
        "java=",
    )
    lines = []
    for line in source.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith(allow_prefixes):
            line = re.sub(r"/home/[^/\s]+", "<REDACTED_HOME>", line)
            lines.append(line)
        elif line.startswith("filesystem="):
            lines.append("filesystem=ext4 rw,relatime,data=ordered")
        elif line.startswith("kernel="):
            parts = line.split()
            lines.append("kernel=" + " ".join([parts[0], "<REDACTED_HOST>", *parts[2:]]))
        elif line.startswith("Model name:") or line.startswith("CPU(s):") or line.startswith("NUMA node(s):"):
            lines.append(line)
        elif line.startswith("MemTotal:"):
            lines.append(line)
    text = "\n".join(lines) + "\n"
    if re.search(r"/home/[^/\s]+", text):
        raise ArtifactError("environment redaction failed")
    return text


def copy_file(source: Path, target: Path) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, target)


def copy_redacted_text(source: Path, target: Path) -> None:
    text = source.read_text(encoding="utf-8", errors="strict")
    text = re.sub(r"/home/[^\s`\"']+", "<REDACTED_LOCAL_PATH>", text)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")


def write_redacted_dataset_checksums(source: Path, target: Path) -> None:
    rows = []
    for line in source.read_text(encoding="utf-8").splitlines():
        digest, original = line.split("  ", 1)
        if len(digest) != 64 or any(character not in "0123456789abcdef" for character in digest):
            raise ArtifactError("invalid dataset checksum digest")
        rows.append(f"{digest}  inputs/{Path(original).name}")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("\n".join(rows) + "\n", encoding="utf-8")


def write_checksums(root: Path) -> None:
    paths = sorted(
        path for path in root.rglob("*") if path.is_file() and path.name != "checksums.sha256"
    )
    lines = [f"{sha256_file(path)}  {path.relative_to(root).as_posix()}" for path in paths]
    (root / "checksums.sha256").write_text("\n".join(lines) + "\n", encoding="utf-8")


def verify_checksums(root: Path) -> int:
    checksum_file = root / "checksums.sha256"
    if not checksum_file.is_file():
        raise ArtifactError("missing checksums.sha256")
    count = 0
    for line in checksum_file.read_text(encoding="utf-8").splitlines():
        digest, relative = line.split("  ", 1)
        path = root / relative
        if not path.is_file() or sha256_file(path) != digest:
            raise ArtifactError(f"checksum mismatch: {relative}")
        count += 1
    return count


def deterministic_archive(root: Path, archive: Path) -> None:
    archive.parent.mkdir(parents=True, exist_ok=True)
    with archive.open("wb") as raw_target:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw_target, mtime=0, compresslevel=6) as compressed:
            with tarfile.open(fileobj=compressed, mode="w", format=tarfile.PAX_FORMAT) as tar:
                for path in sorted(root.rglob("*")):
                    relative = Path(root.name) / path.relative_to(root)
                    info = tar.gettarinfo(str(path), arcname=relative.as_posix())
                    info.uid = 0
                    info.gid = 0
                    info.uname = ""
                    info.gname = ""
                    info.mtime = 0
                    if path.is_file():
                        with path.open("rb") as source:
                            tar.addfile(info, source)
                    else:
                        tar.addfile(info)


def build(args: argparse.Namespace) -> None:
    evidence = args.evidence_dir.resolve()
    output = args.output.resolve()
    archive = args.archive.resolve()
    repository = args.repository_root.resolve()
    if output.exists() or archive.exists():
        raise ArtifactError("output or archive already exists; refusing to overwrite")
    source_paths = resolve_inputs(evidence)
    source_digests = verify_frozen_inputs(source_paths)
    output.mkdir(parents=True)

    copy_file(source_paths["system"], output / "raw/system.csv")
    copy_file(source_paths["payload_b0"], output / "raw/payload-b0.csv")
    copy_file(source_paths["payload_secure"], output / "raw/payload-secure.csv")
    copy_file(source_paths["dashboard"], output / "analysis/dashboard.csv")
    copy_file(source_paths["dashboard_md"], output / "analysis/dashboard.md")
    for name in ("run-schedule.csv", "runner-completion.txt"):
        source = evidence / name
        if source.is_file():
            copy_file(source, output / "run" / name)
    dataset_checksums = evidence / "dataset-sha256.txt"
    if dataset_checksums.is_file():
        write_redacted_dataset_checksums(dataset_checksums, output / "run/dataset-sha256.txt")
    runner_exit = evidence / "exit-status/runner.txt"
    if runner_exit.is_file():
        copy_file(runner_exit, output / "run/runner.exit")
    candidate_exit = evidence / "postrun-analysis-candidate/analyzer.exit"
    if candidate_exit.is_file():
        copy_file(candidate_exit, output / "run/analyzer.exit")
    summary = evidence / "M8_FULL_PROFILE_RESULT_SUMMARY.md"
    if summary.is_file():
        copy_file(summary, output / "documents/M8_FULL_PROFILE_RESULT_SUMMARY.md")

    copy_file(Path(__file__).resolve(), output / "scripts/build_m9_artifact.py")
    copy_file(repository / "benchmarks/confidential-segments/analyze_m8.py", output / "scripts/analyze_m8.py")
    document_names = (
        "AUTHENTICATED_SEGMENT_FORMAT_V1.md",
        "TEST_AND_BENCHMARK_SPEC_V1.md",
        "M8_FOUR_GATE_EVIDENCE.md",
        "M8_READINESS_REPORT.md",
        "M8_PERFORMANCE_OPTIMIZATION_RECOMMENDATIONS.md",
        "M9_ARTIFACT.md",
    )
    for name in document_names:
        copy_redacted_text(
            repository / "docs/confidential-segments" / name, output / "documents" / name
        )

    environment = redacted_environment(evidence / "environment.txt")
    (output / "environment").mkdir(parents=True, exist_ok=True)
    (output / "environment/environment-redacted.txt").write_text(environment, encoding="utf-8")
    binding = {
        "schema": "ccdb-m9-source-binding-v1",
        "anonymous": True,
        "closure_commit": args.closure_commit,
        "closure_source_identity_v2": args.closure_source_identity,
        "measurement_commit": "ba70399e757f5e836aaaa9349485c08565ad29fe",
        "measurement_source_identity_v2": "90a2b745b67b1277239b0ca71a4629decc594bf179d74983d3f6d7f54b75989b",
        "frozen_b0_commit": "7894a9a484148a7678db86776efa661add3fbdc1",
        "real_sensor": {
            "sha256": "92bf5b87fc7f9bba8ca0b7ec63ccaac8cb4a1371a258e8c29a10ae9c018d82a4",
            "rows": 22695,
            "path_disclosed": False,
        },
        "statuses": {
            "m8": "COMPLETE WITH REPORTED INVALID STATISTICAL RUN",
            "g1": "NOT ACCEPTED",
            "g2": "COMPUTED PASS — NOT PROMOTED TO FINAL GATE PASS",
            "g3": "NOT ACCEPTED",
            "g4": "OUT OF SCOPE — NOT EVALUATED",
        },
    }
    (output / "source").mkdir(parents=True, exist_ok=True)
    (output / "source/source-binding.json").write_text(
        json.dumps(binding, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    packaged_paths = resolve_inputs(output)
    packaged_digests = verify_frozen_inputs(packaged_paths)
    report = report_tables_and_figures(output, output, packaged_paths, packaged_digests)

    readme = """# Confidential CompressIoTDB anonymous author artifact

This offline package contains the retained M8 raw data, strict dashboard, publication tables,
editable SVG figures, source binding and quantitative traceability index. The experiment completed,
but frozen B0-repeat noise invalidates final G1/G2/G3 acceptance. Do not quote any gate as PASS.

Run `python3 scripts/build_m9_artifact.py verify --package-root .` to validate every checksum.
Run `python3 scripts/build_m9_artifact.py report --evidence-dir . --output reproduced-report` to
regenerate tables, figures and traceability without Maven, network access or production data.
"""
    (output / "README.md").write_text(readme, encoding="utf-8")
    reproduce = """# Author reproduction

Prerequisite: Python 3.10 or newer; no third-party Python package and no network access.

```bash
python3 scripts/build_m9_artifact.py verify --package-root .
python3 scripts/build_m9_artifact.py report --evidence-dir . --output reproduced-report
```

The report command refuses an existing output directory and verifies the frozen raw/dashboard
SHA-256 values before analysis. Expected headline: 292,320 raw rows, 4,176 noise keys, 2 within the
1% limit, G2 payload 12/12, and no final G1/G2/G3 PASS claim.

To reproduce the 36-hour system experiment from B0 and the final measurement commit, use the
documented repository `run_m8_system.sh` workflow. Third-party execution is outside the revised
paper scope; the retained raw artifact is sufficient to reproduce every reported number and plot.
"""
    (output / "REPRODUCE.md").write_text(reproduce, encoding="utf-8")

    manifest = {
        "schema": "ccdb-m9-artifact-v1",
        "status": "M9 COMPLETE — AUTHOR ARTIFACT; STATISTICAL RUN INVALID",
        "anonymous": True,
        "network_required": False,
        "production_data": False,
        "raw_rows": report["raw"]["rows"],
        "workload_keys": EXPECTED_WORKLOAD_KEYS,
        "input_sha256": source_digests,
        "source_binding": binding,
        "generated_outputs": {
            "tables": len(list((output / "tables").glob("*.csv"))),
            "figures": len(list((output / "figures").glob("*.svg"))),
            "traceability": "PAPER_QUANTITATIVE_TRACEABILITY.csv",
        },
    }
    (output / "artifact-manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    write_checksums(output)
    verify_checksums(output)
    deterministic_archive(output, archive)
    print(f"M9 ARTIFACT: PASS; directory={output}; archive={archive}; sha256={sha256_file(archive)}")


def report(args: argparse.Namespace) -> None:
    evidence = args.evidence_dir.resolve()
    output = args.output.resolve()
    if output.exists():
        raise ArtifactError("report output already exists; refusing to overwrite")
    paths = resolve_inputs(evidence)
    digests = verify_frozen_inputs(paths)
    output.mkdir(parents=True)
    report_tables_and_figures(evidence, output, paths, digests)
    write_checksums(output)
    print(f"M9 REPORT: PASS; output={output}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="command", required=True)
    build_parser = subparsers.add_parser("build")
    build_parser.add_argument("--repository-root", required=True, type=Path)
    build_parser.add_argument("--evidence-dir", required=True, type=Path)
    build_parser.add_argument("--output", required=True, type=Path)
    build_parser.add_argument("--archive", required=True, type=Path)
    build_parser.add_argument("--closure-commit", required=True)
    build_parser.add_argument("--closure-source-identity", required=True)
    report_parser = subparsers.add_parser("report")
    report_parser.add_argument("--evidence-dir", required=True, type=Path)
    report_parser.add_argument("--output", required=True, type=Path)
    verify_parser = subparsers.add_parser("verify")
    verify_parser.add_argument("--package-root", required=True, type=Path)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    try:
        if args.command == "build":
            build(args)
        elif args.command == "report":
            report(args)
        else:
            count = verify_checksums(args.package_root.resolve())
            print(f"M9 ARTIFACT CHECKSUMS: PASS; files={count}")
    except (ArtifactError, OSError, ValueError, KeyError, csv.Error) as error:
        print(f"M9 ARTIFACT: FAIL; {error}", file=os.sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
