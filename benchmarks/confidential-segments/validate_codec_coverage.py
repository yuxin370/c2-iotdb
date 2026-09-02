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

"""Validate formal-correctness SQL evidence for Dictionary and TS_2DIFF."""

from __future__ import annotations

import argparse
import base64
import csv
from decimal import Decimal
import json
from pathlib import Path
from typing import Any


EXPECTED_REQUIRED_MODES = {
    "DICT_FILTER_COUNT": {("Filter", "DICTIONARY", "DIRECT"),
                           ("Aggregation", "DICTIONARY", "DIRECT")},
    "TS2_SUM_RANGE": {("Aggregation", "TS_2DIFF", "DIRECT")},
    "TS2_EXPR_SUM_RANGE": {("Aggregation", "TS_2DIFF", "DIRECT")},
}


class EvidenceError(RuntimeError):
    """Raised when a correctness or execution-mode hard gate fails."""


def load_csv(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8", newline="") as source:
        return list(csv.DictReader(source))


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        value = json.loads(line)
        if value.get("schema_version") != "CCDB-QUERY-TELEMETRY-4":
            raise EvidenceError(f"unexpected telemetry schema at line {line_number}")
        records.append(value)
    return records


def load_expected_results(path: Path) -> dict[str, Decimal]:
    document = json.loads(path.read_text(encoding="utf-8"))
    queries = document.get("real_queries", []) + document.get("synthetic_queries", [])
    return {
        str(query["id"]): Decimal(str(query["expected_numeric_result"]))
        for query in queries
    }


def decode_single_numeric_result(encoded: str) -> Decimal:
    if not encoded:
        raise EvidenceError("correctness preview is missing")
    preview = json.loads(base64.b64decode(encoded).decode("utf-8"))
    rows = preview.get("rows")
    if preview.get("complete") is not True or not isinstance(rows, list) or len(rows) != 1:
        raise EvidenceError(f"expected one complete preview row, observed {rows!r}")
    row = rows[0]
    if not isinstance(row, list) or len(row) != 1 or row[0] is None:
        raise EvidenceError(f"expected one numeric result column, observed {row!r}")
    return Decimal(str(row[0]))


def normalized_modes(record: dict[str, Any]) -> set[tuple[str, str, str]]:
    return {
        (
            str(entry.get("operatorType", "")),
            str(entry.get("encoding", "")).upper(),
            str(entry.get("mode", "")).upper(),
        )
        for entry in record.get("operator_modes", [])
    }


def validate(run_dir: Path, query_catalog: Path, output_dir: Path) -> list[dict[str, Any]]:
    expected = load_expected_results(query_catalog)
    correctness = load_csv(run_dir / "client" / "correctness.csv")
    telemetry = load_jsonl(run_dir / "server-telemetry.jsonl")
    failures: list[str] = []
    output: list[dict[str, Any]] = []

    correctness_by_query = {row["query_id"]: row for row in correctness}
    if set(correctness_by_query) != set(expected):
        failures.append(
            f"query set mismatch: {sorted(correctness_by_query)} != {sorted(expected)}"
        )

    for query_id, expected_value in expected.items():
        client = correctness_by_query.get(query_id)
        if client is None:
            continue
        try:
            observed_value = decode_single_numeric_result(client["result_preview_base64"])
        except (EvidenceError, ValueError, json.JSONDecodeError) as error:
            failures.append(f"{query_id}: {error}")
            continue
        if observed_value != expected_value:
            failures.append(
                f"{query_id}: result {observed_value} != expected {expected_value}"
            )
        if client.get("status") != "PASS" or client.get("row_count") != "1":
            failures.append(f"{query_id}: client correctness status/row count failed")

        samples = [
            record
            for record in telemetry
            if record.get("query_fingerprint") == client.get("query_fingerprint")
            and record.get("variant") == "SEGMENT_AEAD_SELECTIVE"
        ]
        if len(samples) != 4:
            failures.append(f"{query_id}: expected 4 server samples, observed {len(samples)}")

        observed_modes: set[tuple[str, str, str]] = set()
        for index, record in enumerate(samples):
            label = f"{query_id}[{index}]"
            observed_modes.update(normalized_modes(record))
            if record.get("query_status") != "SUCCESS":
                failures.append(f"{label}: query did not succeed")
            if int(record.get("result_row_count", -1)) != 1:
                failures.append(f"{label}: result_row_count is not 1")
            for field in (
                "segments_selected",
                "payload_aead_success_count",
                "authenticated_index_lookup_count",
                "index_authentication_success_count",
            ):
                if int(record.get(field, 0)) <= 0:
                    failures.append(f"{label}: {field} was not positive")
            for field in (
                "aead_failure_count",
                "directory_aead_failure_count",
                "payload_aead_failure_count",
                "index_authentication_failure_count",
                "scalar_fallback_count",
                "materialized_operator_count",
                "materialized_bytes",
            ):
                if int(record.get(field, 0)) != 0:
                    failures.append(f"{label}: {field} was not zero")

            modes = normalized_modes(record)
            missing = EXPECTED_REQUIRED_MODES[query_id] - modes
            if missing:
                failures.append(f"{label}: required modes missing: {sorted(missing)}")
            if query_id != "TS2_EXPR_SUM_RANGE" and int(
                record.get("partial_operator_count", 0)
            ) != 0:
                failures.append(f"{label}: unexpected PARTIAL operator")
            if query_id == "TS2_EXPR_SUM_RANGE":
                expression_modes = {
                    mode for operator, encoding, mode in modes
                    if operator == "Expression" and encoding == "TS_2DIFF"
                }
                if not expression_modes or not expression_modes <= {"DIRECT", "PARTIAL"}:
                    failures.append(
                        f"{label}: TS_2DIFF expression must be DIRECT or PARTIAL, "
                        f"observed {sorted(expression_modes)}"
                    )

        encoding = "DICTIONARY" if query_id.startswith("DICT") else "TS_2DIFF"
        output.append(
            {
                "result_class": "FORMAL_CORRECTNESS",
                "query_id": query_id,
                "encoding": encoding,
                "expected_result": str(expected_value),
                "observed_result": str(observed_value),
                "server_sample_count": len(samples),
                "operator_modes": json.dumps(sorted(observed_modes), separators=(",", ":")),
                "fallback_count": sum(
                    int(sample.get("scalar_fallback_count", 0)) for sample in samples
                ),
                "intermediate_materialized_bytes": sum(
                    int(sample.get("materialized_bytes", 0)) for sample in samples
                ),
                "status": "PASS",
            }
        )

    if failures:
        raise EvidenceError("codec coverage hard gate failed:\n" + "\n".join(failures))

    output_dir.mkdir(parents=True, exist_ok=False)
    fields = list(output[0])
    with (output_dir / "paper-ready-codec-coverage.csv").open(
        "w", encoding="utf-8", newline=""
    ) as target:
        writer = csv.DictWriter(target, fieldnames=fields)
        writer.writeheader()
        writer.writerows(output)
    summary = {
        "schema_version": "CCDB-CODEC-COVERAGE-SUMMARY-1",
        "result_class": "FORMAL_CORRECTNESS",
        "performance_claims": "NONE",
        "source_data_policy": "EXISTING_TSFILES_STRUCTURE_PRESERVING_SEGMENT_REFRAMING",
        "query_count": len(output),
        "encodings": ["DICTIONARY", "TS_2DIFF"],
        "status": "PASS",
    }
    (output_dir / "codec-coverage-summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return output


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--run-dir", type=Path, required=True)
    parser.add_argument("--query-catalog", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    arguments = parser.parse_args()
    rows = validate(arguments.run_dir, arguments.query_catalog, arguments.output_dir)
    print(f"CODEC_COVERAGE_SUMMARY_PASS queries={len(rows)}")


if __name__ == "__main__":
    main()
