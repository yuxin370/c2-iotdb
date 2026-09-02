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
"""Pair deterministic B0/SECURE TsFile sizes without running timed queries."""

from __future__ import annotations

import argparse
import csv
import statistics
from pathlib import Path


class StorageSummaryError(ValueError):
    """Raised when generated storage evidence cannot be paired exactly."""


def summarize(data_directory: Path) -> list[dict[str, object]]:
    datasets: dict[str, dict[str, int]] = {}
    for path in sorted(data_directory.glob("*.tsfile")):
        try:
            variant, dataset = path.name.split("-", 1)
        except ValueError as error:
            raise StorageSummaryError(f"unexpected TsFile name: {path.name}") from error
        variant = variant.upper()
        if variant not in {"B0", "SECURE"}:
            continue
        variants = datasets.setdefault(dataset, {})
        if variant in variants:
            raise StorageSummaryError(f"duplicate {variant} dataset: {dataset}")
        size = path.stat().st_size
        if size <= 0:
            raise StorageSummaryError(f"empty TsFile: {path}")
        variants[variant] = size
    if not datasets:
        raise StorageSummaryError("no B0/SECURE TsFiles found")

    rows: list[dict[str, object]] = []
    for dataset, variants in sorted(datasets.items()):
        if set(variants) != {"B0", "SECURE"}:
            raise StorageSummaryError(f"unpaired storage dataset: {dataset}")
        baseline = variants["B0"]
        secure = variants["SECURE"]
        rows.append(
            {
                "dataset": dataset,
                "b0_file_bytes": baseline,
                "secure_file_bytes": secure,
                "secure_to_b0_size_ratio": secure / baseline,
                "secure_size_overhead_percent": (secure / baseline - 1.0) * 100.0,
            }
        )
    return rows


def write_csv(path: Path, rows: list[dict[str, object]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as target:
        writer = csv.DictWriter(target, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def write_markdown(path: Path, rows: list[dict[str, object]]) -> None:
    median_ratio = statistics.median(float(row["secure_to_b0_size_ratio"]) for row in rows)
    lines = [
        "# M8 deterministic storage comparison",
        "",
        f"Paired datasets: **{len(rows)}**",
        "",
        f"Median SECURE/B0 file-size ratio: **{median_ratio:.3f}**",
        "",
        "Timed query results are intentionally absent until the noise preflight passes.",
    ]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", required=True, type=Path)
    parser.add_argument("--output-csv", required=True, type=Path)
    parser.add_argument("--output-md", required=True, type=Path)
    arguments = parser.parse_args()
    try:
        rows = summarize(arguments.data_dir)
        write_csv(arguments.output_csv, rows)
        write_markdown(arguments.output_md, rows)
    except (OSError, StorageSummaryError) as error:
        print(f"M8 storage summary failed: {error}", file=__import__("sys").stderr)
        return 2
    print(f"M8 storage summary PASS: paired_datasets={len(rows)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
