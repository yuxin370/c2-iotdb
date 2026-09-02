#!/usr/bin/env python3

# Licensed to the Apache Software Foundation (ASF) under one
# or more contributor license agreements.  See the NOTICE file
# distributed with this work for additional information
# regarding copyright ownership.  The ASF licenses this file
# to You under the Apache License, Version 2.0 (the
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

"""Build paper evidence for RQ5/RQ6 without reusing noisy latency samples."""

from __future__ import annotations

import argparse
import csv
import json
import math
from pathlib import Path
from typing import Any


class EvidenceError(RuntimeError):
    """Raised when an input cannot support the scoped paper claim."""


QUERY_FRACTIONS = {
    "RLE_SUBSET_TIME_001": 0.001,
    "RLE_SUBSET_TIME_01": 0.01,
    "RLE_SUBSET_TIME_10": 0.1,
    "RLE_SUBSET_TIME_50": 0.5,
    "RLE_SUBSET_TIME_100": 1.0,
}
VARIANTS = {"WHOLE_PAGE_AEAD", "SEGMENT_AEAD_ALL", "SEGMENT_AEAD_SELECTIVE"}


def read_csv(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8", newline="") as source:
        rows = list(csv.DictReader(source))
    if not rows:
        raise EvidenceError(f"empty CSV: {path}")
    return rows


def load_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise EvidenceError(f"expected JSON object: {path}")
    return value


def number(row: dict[str, str], field: str) -> float:
    try:
        return float(row[field])
    except (KeyError, ValueError) as error:
        raise EvidenceError(f"invalid {field!r} in row {row}") from error


def integral(row: dict[str, str], field: str) -> int:
    value = number(row, field)
    if not value.is_integer():
        raise EvidenceError(f"expected integral {field}: {value}")
    return int(value)


def geometric_mean(values: list[float]) -> float:
    if not values or any(value <= 0 for value in values):
        raise EvidenceError("geometric mean requires positive values")
    return math.exp(sum(math.log(value) for value in values) / len(values))


def validate_samples(rows: list[dict[str, str]]) -> None:
    relevant = [row for row in rows if row.get("query_id") in QUERY_FRACTIONS]
    if not relevant:
        raise EvidenceError("no RLE selectivity samples")
    for row in relevant:
        if row.get("variant") not in VARIANTS:
            raise EvidenceError(f"unexpected variant: {row.get('variant')}")
        if row.get("query_status") != "SUCCESS":
            raise EvidenceError(f"query did not succeed: {row.get('query_id')}")
        for field in (
            "partial_operator_count",
            "scalar_fallback_count",
            "materialized_operator_count",
            "materialized_bytes",
            "aead_failure_count",
            "index_authentication_failure_count",
        ):
            if integral(row, field) != 0:
                raise EvidenceError(
                    f"non-zero {field} for {row.get('query_id')}:{row.get('variant')}"
                )
        if integral(row, "direct_operator_count") <= 0:
            raise EvidenceError(
                f"missing DIRECT evidence for {row.get('query_id')}:{row.get('variant')}"
            )


def mechanism_rows(summary_rows: list[dict[str, str]]) -> list[dict[str, Any]]:
    indexed = {
        (row.get("query_id", ""), row.get("variant", "")): row
        for row in summary_rows
    }
    expected = {(query, variant) for query in QUERY_FRACTIONS for variant in VARIANTS}
    if set(indexed) != expected:
        missing = sorted(expected - set(indexed))
        extra = sorted(set(indexed) - expected)
        raise EvidenceError(f"unexpected query/variant matrix; missing={missing}, extra={extra}")

    output: list[dict[str, Any]] = []
    previous_selective_bytes = -1
    strict_reduction = False
    for query_id, fraction in sorted(QUERY_FRACTIONS.items(), key=lambda item: item[1]):
        whole = indexed[(query_id, "WHOLE_PAGE_AEAD")]
        all_row = indexed[(query_id, "SEGMENT_AEAD_ALL")]
        selective = indexed[(query_id, "SEGMENT_AEAD_SELECTIVE")]
        if min(integral(row, "sample_count") for row in (whole, all_row, selective)) < 10:
            raise EvidenceError(f"insufficient samples for {query_id}")

        all_considered = integral(all_row, "median_segments_considered")
        all_selected = integral(all_row, "median_segments_selected")
        selective_considered = integral(selective, "median_segments_considered")
        selective_selected = integral(selective, "median_segments_selected")
        all_bytes = integral(all_row, "median_payload_plaintext_bytes_decrypted")
        selective_bytes = integral(selective, "median_payload_plaintext_bytes_decrypted")
        whole_bytes = integral(whole, "median_payload_plaintext_bytes_decrypted")
        if all_considered != all_selected or selective_considered != all_considered:
            raise EvidenceError(f"Segment-All/Selective candidate mismatch for {query_id}")
        if selective_selected > all_selected or selective_bytes > all_bytes:
            raise EvidenceError(f"selective mode opened more data for {query_id}")
        if selective_bytes < previous_selective_bytes:
            raise EvidenceError("selective bytes are not monotonic with selection fraction")
        previous_selective_bytes = selective_bytes
        if fraction == 1.0:
            if selective_selected != all_selected or selective_bytes != all_bytes:
                raise EvidenceError("100% selection does not converge to Segment-All")
        elif selective_bytes < all_bytes:
            strict_reduction = True

        segment_reduction = 1.0 - selective_selected / all_selected
        byte_reduction = 1.0 - selective_bytes / all_bytes
        output.append(
            {
                "result_class": "FORMAL_MECHANISM_ONLY",
                "query_id": query_id,
                "selection_fraction": fraction,
                "segment_all_considered": all_considered,
                "segment_all_selected": all_selected,
                "segment_selective_selected": selective_selected,
                "selected_segment_reduction": segment_reduction,
                "whole_page_payload_bytes": whole_bytes,
                "segment_all_payload_bytes": all_bytes,
                "segment_selective_payload_bytes": selective_bytes,
                "read_auth_decrypt_reduction": byte_reduction,
                "full_scan_convergence": fraction == 1.0,
                "latency_claim": "NONE_NOISE_GATE_FAILED",
            }
        )
    if not strict_reduction:
        raise EvidenceError("no sub-full query strictly reduced decrypted bytes")
    return output


def granularity_rows(rows: list[dict[str, str]]) -> list[dict[str, Any]]:
    output: list[dict[str, Any]] = []
    selected_count = 0
    for row in rows:
        selected = row.get("selected_default", "").lower() == "true"
        selected_count += selected
        output.append(
            {
                "result_class": "TUNING_MECHANISM_ONLY",
                "granularity_label": row["granularity_label"],
                "segment_logical_positions": int(row["segment_logical_positions"]),
                "storage_overhead_fraction": number(row, "storage_overhead_fraction"),
                "mean_decryption_reduction": number(row, "mean_decryption_reduction"),
                "maximum_decryption_reduction": number(row, "maximum_decryption_reduction"),
                "strict_reduction": row.get("strict_reduction", "").lower() == "true",
                "selected_default": selected,
                "latency_claim": "NONE_TUNING_ONLY",
            }
        )
    if selected_count != 1:
        raise EvidenceError(f"expected one selected granularity, found {selected_count}")
    return output


def write_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8", newline="") as target:
        writer = csv.DictWriter(target, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def eps_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def write_eps(
    path: Path,
    mechanisms: list[dict[str, Any]],
    granularities: list[dict[str, Any]],
) -> None:
    width, height = 760, 300
    commands = [
        "%!PS-Adobe-3.0 EPSF-3.0",
        f"%%BoundingBox: 0 0 {width} {height}",
        "%%Creator: build_paper_rq6_mechanism_evidence.py",
        "%%EndComments",
        "/F {/Helvetica findfont exch scalefont setfont} bind def",
        "/C {newpath 0 360 arc closepath fill} bind def",
        "10 F",
    ]

    def text_at(x: float, y: float, text: str, size: int = 9) -> None:
        commands.extend([f"{size} F", f"{x:.2f} {y:.2f} moveto ({eps_escape(text)}) show"])

    def axes(left: float, bottom: float, plot_width: float, plot_height: float) -> None:
        commands.extend(
            [
                "0 setgray 0.8 setlinewidth",
                f"newpath {left} {bottom} moveto {left} {bottom + plot_height} lineto stroke",
                f"newpath {left} {bottom} moveto {left + plot_width} {bottom} lineto stroke",
            ]
        )

    # Panel A: query selection mechanism.
    left, bottom, plot_width, plot_height = 54, 48, 300, 190
    axes(left, bottom, plot_width, plot_height)
    text_at(105, 270, "(a) Query-driven segment selection", 11)
    for tick in range(0, 41, 10):
        y = bottom + plot_height * tick / 40
        commands.append(f"0.88 setgray newpath {left} {y:.2f} moveto {left + plot_width} {y:.2f} lineto stroke")
        commands.append("0 setgray")
        text_at(25, y - 3, str(tick), 8)
    text_at(2, 244, "Reduction (%)", 9)
    x_positions = [left + index * plot_width / 4 for index in range(5)]
    labels = ["0.1", "1", "10", "50", "100"]
    for x, label in zip(x_positions, labels):
        text_at(x - 7, bottom - 18, label, 8)
    text_at(170, 13, "Query selectivity (%)", 9)

    series = [
        ("read/auth/decrypt bytes", [100 * row["read_auth_decrypt_reduction"] for row in mechanisms], "0.10 0.35 0.75", False),
        ("opened segments", [100 * row["selected_segment_reduction"] for row in mechanisms], "0.80 0.25 0.15", True),
    ]
    for label, values, color, dashed in series:
        commands.append(f"{color} setrgbcolor 1.8 setlinewidth")
        commands.append("[5 3] 0 setdash" if dashed else "[] 0 setdash")
        points = [(x, bottom + plot_height * value / 40) for x, value in zip(x_positions, values)]
        commands.append(
            "newpath "
            + " ".join(
                f"{x:.2f} {y:.2f} {'moveto' if index == 0 else 'lineto'}"
                for index, (x, y) in enumerate(points)
            )
            + " stroke"
        )
        commands.append("[] 0 setdash")
        for x, y in points:
            commands.append(f"newpath {x:.2f} {y:.2f} 3 C")
    commands.extend(
        [
            "0.10 0.35 0.75 setrgbcolor newpath 70 251 moveto 94 251 lineto stroke newpath 82 251 3 C",
            "0 setgray",
        ]
    )
    text_at(99, 247, "read/auth/decrypt bytes", 8)
    commands.extend(
        [
            "0.80 0.25 0.15 setrgbcolor [5 3] 0 setdash newpath 225 251 moveto 249 251 lineto stroke [] 0 setdash newpath 237 251 3 C",
            "0 setgray",
        ]
    )
    text_at(254, 247, "opened segments", 8)

    # Panel B: deterministic storage/selectivity trade-off.
    left, bottom, plot_width, plot_height = 430, 48, 285, 190
    axes(left, bottom, plot_width, plot_height)
    text_at(478, 270, "(b) Segment granularity trade-off", 11)
    for tick in range(0, 81, 20):
        y = bottom + plot_height * tick / 80
        commands.append(f"0.88 setgray newpath {left} {y:.2f} moveto {left + plot_width} {y:.2f} lineto stroke")
        commands.append("0 setgray")
        text_at(404, y - 3, str(tick), 8)
    for tick in range(0, 81, 20):
        x = left + plot_width * tick / 80
        text_at(x - 5, bottom - 18, str(tick), 8)
    text_at(520, 13, "Storage overhead (%)", 9)
    text_at(373, 244, "Maximum decryption reduction (%)", 8)
    for row in granularities:
        x = left + plot_width * (100 * row["storage_overhead_fraction"]) / 80
        y = bottom + plot_height * (100 * row["maximum_decryption_reduction"]) / 80
        if row["selected_default"]:
            commands.append("0.10 0.35 0.75 setrgbcolor")
            radius = 5
        else:
            commands.append("0.35 setgray")
            radius = 3.5
        commands.append(f"newpath {x:.2f} {y:.2f} {radius} C")
        text_at(x + 6, y + 3, str(row["granularity_label"]), 8)
    commands.extend(["0 setgray", "showpage", "%%EOF"])
    path.write_text("\n".join(commands) + "\n", encoding="ascii")


def build(arguments: argparse.Namespace) -> dict[str, Any]:
    query_summary = read_csv(arguments.query_summary)
    query_samples = read_csv(arguments.query_samples)
    granularity_input = read_csv(arguments.granularity_csv)
    whole = load_json(arguments.whole_page_summary)
    storage_rows = {row["variant"]: row for row in read_csv(arguments.storage_csv)}

    validate_samples(query_samples)
    mechanisms = mechanism_rows(query_summary)
    granularities = granularity_rows(granularity_input)
    if whole.get("status") != "PASS" or whole.get("noise_gate_status") != "PASS":
        raise EvidenceError("Whole-Page frozen baseline did not pass its gates")
    comparison_rows = whole.get("comparisons")
    if not isinstance(comparison_rows, list) or len(comparison_rows) != 6:
        raise EvidenceError("expected six Whole-Page comparison queries")
    whole_ratio = geometric_mean(
        [float(row["secure_to_plain_server_median_ratio"]) for row in comparison_rows]
    )

    required_storage = {"CompressIoTDB", "Uncompressed", "Secure-Paper"}
    if not required_storage.issubset(storage_rows):
        raise EvidenceError(f"missing storage variants: {sorted(required_storage - storage_rows.keys())}")
    compressed_bytes = int(storage_rows["CompressIoTDB"]["tsfile_bytes"])
    secure_page_bytes = int(storage_rows["Secure-Paper"]["tsfile_bytes"])
    uncompressed_bytes = int(storage_rows["Uncompressed"]["tsfile_bytes"])

    if arguments.output_dir.exists():
        raise EvidenceError(f"refusing to overwrite output: {arguments.output_dir}")
    arguments.output_dir.mkdir(parents=True)
    write_csv(arguments.output_dir / "paper-ready-rq6-mechanism.csv", mechanisms)
    write_csv(arguments.output_dir / "paper-ready-rq6-granularity.csv", granularities)
    write_eps(arguments.output_dir / "rq6-selectivity-mechanism.eps", mechanisms, granularities)

    summary = {
        "schema_version": "CCDB-PAPER-RQ6-MECHANISM-1",
        "status": "PASS",
        "result_class": "FORMAL_MECHANISM_WITH_FROZEN_WHOLE_PAGE_LATENCY",
        "experiment_design": {
            "database_rerun": False,
            "selectivity_fractions": [row["selection_fraction"] for row in mechanisms],
            "segment_modes": ["SEGMENT_AEAD_ALL", "SEGMENT_AEAD_SELECTIVE"],
            "latency_scope": "WHOLE_PAGE_FROZEN_BASELINE_ONLY",
            "selectivity_latency_scope": "EXCLUDED_NOISE_GATE_FAILED",
        },
        "whole_page_cache_aligned_geomean_ratio": whole_ratio,
        "whole_page_query_count": len(comparison_rows),
        "whole_page_sample_count_per_variant": 20,
        "compressed_tsfile_bytes": compressed_bytes,
        "secure_page_tsfile_bytes": secure_page_bytes,
        "uncompressed_tsfile_bytes": uncompressed_bytes,
        "secure_page_storage_overhead_fraction": secure_page_bytes / compressed_bytes - 1.0,
        "secure_page_space_saving_vs_uncompressed": 1.0 - secure_page_bytes / uncompressed_bytes,
        "selected_segment_logical_positions": next(
            row["segment_logical_positions"] for row in granularities if row["selected_default"]
        ),
        "selected_segment_storage_overhead_fraction": next(
            row["storage_overhead_fraction"] for row in granularities if row["selected_default"]
        ),
        "selectivity_mechanism_rows": len(mechanisms),
        "maximum_formal_read_auth_decrypt_reduction": max(
            row["read_auth_decrypt_reduction"] for row in mechanisms
        ),
        "full_scan_convergence": mechanisms[-1]["full_scan_convergence"],
        "direct_execution": True,
        "fallback_count": 0,
        "intermediate_materialized_bytes": 0,
        "claims_not_supported": [
            "SEGMENT_SELECTIVE_LATENCY_SPEEDUP",
            "SEGMENT_LATENCY_BREAK_EVEN_POINT",
            "PRODUCTION_POLICY_LATENCY",
        ],
        "inputs": {
            "query_summary": str(arguments.query_summary.resolve()),
            "query_samples": str(arguments.query_samples.resolve()),
            "granularity_csv": str(arguments.granularity_csv.resolve()),
            "whole_page_summary": str(arguments.whole_page_summary.resolve()),
            "storage_csv": str(arguments.storage_csv.resolve()),
        },
    }
    (arguments.output_dir / "paper-ready-rq5-rq6-summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return summary


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--query-summary", type=Path, required=True)
    parser.add_argument("--query-samples", type=Path, required=True)
    parser.add_argument("--granularity-csv", type=Path, required=True)
    parser.add_argument("--whole-page-summary", type=Path, required=True)
    parser.add_argument("--storage-csv", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    arguments = parser.parse_args()
    try:
        summary = build(arguments)
    except EvidenceError as error:
        raise SystemExit(f"PAPER_RQ6_EVIDENCE_BLOCKED: {error}") from None
    print(
        "PAPER_RQ6_EVIDENCE_PASS "
        f"rows={summary['selectivity_mechanism_rows']} "
        f"whole_ratio={summary['whole_page_cache_aligned_geomean_ratio']:.6f} "
        f"max_reduction={summary['maximum_formal_read_auth_decrypt_reduction']:.6f} "
        f"output={arguments.output_dir}"
    )


if __name__ == "__main__":
    main()
