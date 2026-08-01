#!/usr/bin/env python3
"""Validate the offline frozen-B0/final-tree compatibility matrix."""

from __future__ import annotations

import argparse
import csv
import hashlib
from pathlib import Path


REQUIRED_COLUMNS = {
    "case_id",
    "fixture",
    "writer_identity",
    "reader_identity",
    "expected_outcome",
    "actual_outcome",
    "failure_classification",
    "file_version",
    "rows",
    "result_digest",
    "fixture_sha256",
    "status",
}

EXPECTED_CASES = {
    "b0_write_read_v4": ("B0", "B0", "SUCCESS", "NONE", "4"),
    "final_reads_b0_v4": ("B0", "FINAL", "SUCCESS", "NONE", "4"),
    "final_write_read_v4": ("FINAL", "FINAL", "SUCCESS", "NONE", "4"),
    "b0_reads_final_v4": ("FINAL", "B0", "SUCCESS", "NONE", "4"),
    "final_write_read_v5": ("FINAL", "FINAL", "SUCCESS", "NONE", "5"),
    "b0_rejects_v5": (
        "FINAL",
        "B0",
        "REJECT:UNSUPPORTED_FILE_VERSION",
        "UNSUPPORTED_FILE_VERSION",
        "5",
    ),
    "final_v5_missing_key": (
        "FINAL",
        "FINAL",
        "REJECT:KEY_UNAVAILABLE",
        "KEY_UNAVAILABLE",
        "5",
    ),
    "final_v5_wrong_key": (
        "FINAL",
        "FINAL",
        "REJECT:AUTHENTICATION_FAILED",
        "AUTHENTICATION_FAILED",
        "5",
    ),
    "final_unknown_secure_version": (
        "FINAL",
        "FINAL",
        "REJECT:UNSUPPORTED_SECURE_VERSION",
        "UNSUPPORTED_SECURE_VERSION",
        "5",
    ),
    "final_rejects_agcm_prototype": (
        "PROTOTYPE",
        "FINAL",
        "REJECT:PROTOTYPE_FORMAT_UNSUPPORTED",
        "PROTOTYPE_FORMAT_UNSUPPORTED",
        "5",
    ),
    "final_rejects_pgcm_prototype": (
        "PROTOTYPE",
        "FINAL",
        "REJECT:PROTOTYPE_FORMAT_UNSUPPORTED",
        "PROTOTYPE_FORMAT_UNSUPPORTED",
        "5",
    ),
}


class EvidenceError(Exception):
    pass


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--compatibility-csv", required=True, type=Path)
    parser.add_argument("--fixtures-dir", required=True, type=Path)
    parser.add_argument("--b0-identity-file", required=True, type=Path)
    parser.add_argument("--final-identity-file", required=True, type=Path)
    parser.add_argument("--output-md", required=True, type=Path)
    return parser.parse_args()


def is_sha256(value: str) -> bool:
    return len(value) == 64 and all(character in "0123456789abcdef" for character in value.lower())


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def read_identity(path: Path) -> str:
    if not path.is_file():
        raise EvidenceError(f"missing identity file: {path}")
    value = path.read_text(encoding="utf-8").strip()
    if not value:
        raise EvidenceError(f"empty identity file: {path}")
    return value


def validate(
    csv_path: Path, fixtures_dir: Path, b0_identity: str, final_identity: str
) -> list[dict[str, str]]:
    if not csv_path.is_file():
        raise EvidenceError(f"missing compatibility CSV: {csv_path}")
    with csv_path.open(newline="", encoding="utf-8") as source:
        reader = csv.DictReader(source)
        fields = set(reader.fieldnames or ())
        missing = sorted(REQUIRED_COLUMNS - fields)
        if missing:
            raise EvidenceError(f"missing columns: {', '.join(missing)}")
        raw_rows = list(reader)
    rows = {row["case_id"]: row for row in raw_rows}
    if len(rows) != len(raw_rows):
        raise EvidenceError("duplicate case_id")
    if set(rows) != set(EXPECTED_CASES):
        raise EvidenceError(
            f"case mismatch: missing={sorted(set(EXPECTED_CASES) - set(rows))}, "
            f"extra={sorted(set(rows) - set(EXPECTED_CASES))}"
        )

    resolved = {"B0": b0_identity, "FINAL": final_identity, "PROTOTYPE": "PROTOTYPE"}
    for case_id, expectation in EXPECTED_CASES.items():
        writer, reader, outcome, failure, version = expectation
        row = rows[case_id]
        if row["writer_identity"] != resolved[writer]:
            raise EvidenceError(f"{case_id}: writer identity mismatch")
        if row["reader_identity"] != resolved[reader]:
            raise EvidenceError(f"{case_id}: reader identity mismatch")
        if row["expected_outcome"] != outcome or row["actual_outcome"] != outcome:
            raise EvidenceError(f"{case_id}: outcome mismatch")
        if row["failure_classification"] != failure:
            raise EvidenceError(f"{case_id}: failure classification mismatch")
        if row["file_version"] != version:
            raise EvidenceError(f"{case_id}: file version mismatch")
        if row["status"] != "PASS":
            raise EvidenceError(f"{case_id}: row is not PASS")
        if not is_sha256(row["fixture_sha256"]):
            raise EvidenceError(f"{case_id}: invalid fixture SHA-256")
        fixture = fixtures_dir / row["fixture"]
        if not fixture.is_file() or file_sha256(fixture) != row["fixture_sha256"].lower():
            raise EvidenceError(f"{case_id}: fixture digest mismatch")
        if outcome == "SUCCESS":
            if int(row["rows"]) != 128 or not is_sha256(row["result_digest"]):
                raise EvidenceError(f"{case_id}: invalid successful result")
        elif int(row["rows"]) != 0 or row["result_digest"]:
            raise EvidenceError(f"{case_id}: rejected result published rows or digest")

    success_digests = {
        row["result_digest"] for row in rows.values() if row["actual_outcome"] == "SUCCESS"
    }
    if len(success_digests) != 1:
        raise EvidenceError("successful v4/v5 logical result digests disagree")
    return [rows[case_id] for case_id in sorted(rows)]


def write_summary(
    output: Path,
    rows: list[dict[str, str]],
    b0_identity: str,
    final_identity: str,
) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        "# Frozen B0 compatibility result",
        "",
        "Overall: **PASS**",
        "",
        f"- Frozen B0 identity: `{b0_identity}`",
        f"- Final-tree identity: `{final_identity}`",
        f"- Validated cases: {len(rows)}",
        "- Network use: forbidden by the runner (`mvn -o`)",
        "",
        "| Case | Outcome | Failure classification | Fixture SHA-256 |",
        "| --- | --- | --- | --- |",
    ]
    for row in rows:
        lines.append(
            f"| {row['case_id']} | {row['actual_outcome']} | "
            f"{row['failure_classification']} | `{row['fixture_sha256']}` |"
        )
    lines.extend(
        [
            "",
            "This compatibility PASS is not an M8 or G1/G2/G3/G4 gate result.",
        ]
    )
    output.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    args = parse_args()
    try:
        b0_identity = read_identity(args.b0_identity_file)
        final_identity = read_identity(args.final_identity_file)
        rows = validate(
            args.compatibility_csv,
            args.fixtures_dir,
            b0_identity,
            final_identity,
        )
        write_summary(args.output_md, rows, b0_identity, final_identity)
    except (EvidenceError, OSError, ValueError) as error:
        print(f"B0 compatibility evidence rejected: {error}")
        return 1
    print(f"B0 compatibility evidence accepted: {len(rows)} cases")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
