#!/usr/bin/env python3
"""Strictly validate an offline M6 P0 public-query host evidence package."""

from __future__ import annotations

import argparse
import csv
import hashlib
import importlib.util
import json
import re
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


SCRIPT_DIR = Path(__file__).resolve().parent
M7_ANALYZER_PATH = SCRIPT_DIR / "analyze_m7_host_validation.py"
# The shared helper emits output-location-invariant v2 identities and validates historical v1.
M7_SPEC = importlib.util.spec_from_file_location("m7_identity", M7_ANALYZER_PATH)
if M7_SPEC is None or M7_SPEC.loader is None:
    raise RuntimeError(f"cannot load source identity helper: {M7_ANALYZER_PATH}")
M7 = importlib.util.module_from_spec(M7_SPEC)
M7_SPEC.loader.exec_module(M7)

RUN_SCHEMA = "ccdb-m6-p0-host-validation-v2"
RUN_CONFIG_SCHEMA = "ccdb-m6-p0-run-config-v2"
RAW_SCHEMA = "CCDB-M6-P0-RESULT-2"
B0_SCHEMA = "CCDB-M6-P0-B0-OBSERVATION-1"
B0_COMMIT = "7894a9a484148a7678db86776efa661add3fbdc1"
EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
SHA256 = re.compile(r"[0-9a-f]{64}")
DEFINITION_FIELDS = (
    "matrix_key",
    "file_format",
    "encoding",
    "data_type",
    "distribution",
    "aligned",
    "page_count",
    "chunk_count",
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
    "expected_execution_mode",
    "expected_fallback_reason",
)
RAW_FIELDS = {
    "schema_version",
    "source_identity",
    "matrix_key",
    "file_format",
    "file_variant",
    "writer_identity",
    "reader_identity",
    "b0_reader_identity",
    "dataset_seed",
    "dataset_sha256",
    "fixture_path",
    "fixture_sha256",
    "deletion_metadata_path",
    "deletion_metadata_sha256",
    "deletion_metadata_kind",
    "b0_observation_path",
    "b0_observation_sha256",
    "encoding",
    "data_type",
    "distribution",
    "aligned",
    "page_count",
    "chunk_count",
    "actual_page_count",
    "actual_chunk_count",
    "input_order",
    "scan_order",
    "null_density",
    "deletion_shape",
    "query_type",
    "aggregation_kind",
    "aggregation_execution_layer",
    "oracle_execution_layer",
    "expected_execution_mode",
    "actual_execution_mode",
    "reader_report_mode",
    "fallback_reason",
    "selective_basis",
    "expected_row_count",
    "actual_row_count",
    "expected_result_digest",
    "actual_result_digest",
    "selected_ciphertext_bytes",
    "available_ciphertext_bytes",
    "opened_segment_count",
    "publication_result",
    "reader_entrypoint",
    "secure_legacy_retry",
    "actual_file_version",
    "test_status",
    "error_category",
    "elapsed_time",
    "result_log",
    "result_log_sha256",
}
B0_FIELDS = {
    "schema_version",
    "matrix_key",
    "writer_identity",
    "reader_identity",
    "dataset_seed",
    "dataset_sha256",
    "fixture_path",
    "fixture_sha256",
    "raw_row_count",
    "raw_result_digest",
    "file_version",
    "status",
}
ENVIRONMENT_FILES = (
    "java-version.txt",
    "maven-version.txt",
    "uname.txt",
    "lscpu.txt",
    "numa.txt",
    "memory.txt",
    "filesystem.txt",
    "mounts.txt",
)


class EvidenceError(Exception):
    pass


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def load_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise EvidenceError(f"cannot parse {path}: {error}") from error
    if not isinstance(value, dict):
        raise EvidenceError(f"JSON root is not an object: {path}")
    return value


def artifact_ref(root: Path, relative: str) -> dict[str, Any]:
    path = root / relative
    if not path.is_file():
        raise EvidenceError(f"missing artifact: {relative}")
    return {"path": relative, "length": path.stat().st_size, "sha256": sha256_file(path)}


def verify_ref(root: Path, value: Any, label: str) -> Path:
    if not isinstance(value, dict) or set(value) != {"path", "length", "sha256"}:
        raise EvidenceError(f"malformed artifact reference: {label}")
    relative = str(value["path"])
    path = (root / relative).resolve()
    try:
        path.relative_to(root.resolve())
    except ValueError as error:
        raise EvidenceError(f"artifact escapes evidence directory: {relative}") from error
    if not path.is_file() or path.stat().st_size != int(value["length"]):
        raise EvidenceError(f"missing or wrong-length artifact: {label}")
    digest = str(value["sha256"])
    if not SHA256.fullmatch(digest) or sha256_file(path) != digest:
        raise EvidenceError(f"SHA-256 mismatch: {label}")
    return path


def read_csv(path: Path) -> tuple[list[str], list[dict[str, str]]]:
    with path.open(newline="", encoding="utf-8") as source:
        reader = csv.DictReader(source)
        fields = list(reader.fieldnames or ())
        if len(fields) != len(set(fields)):
            raise EvidenceError(f"duplicate CSV column: {path}")
        rows = list(reader)
    return fields, rows


def definition_rows(path: Path) -> dict[str, dict[str, str]]:
    fields, rows = read_csv(path)
    missing = sorted(set(DEFINITION_FIELDS) - set(fields))
    if missing:
        raise EvidenceError(f"matrix definition missing columns: {missing}")
    result: dict[str, dict[str, str]] = {}
    for row in rows:
        key = row["matrix_key"]
        if not key or key in result:
            raise EvidenceError(f"empty or duplicate matrix key: {key!r}")
        result[key] = row
    if len(result) != 8_352:
        raise EvidenceError(f"frozen M6 key space is {len(result)}, expected 8352")
    return result


def integer(row: dict[str, str], field: str, key: str, minimum: int = 0) -> int:
    try:
        value = int(row[field])
    except (KeyError, ValueError) as error:
        raise EvidenceError(f"{key}: invalid integer {field}") from error
    if value < minimum:
        raise EvidenceError(f"{key}: {field} is less than {minimum}")
    return value


def verify_row_artifact(
    evidence: Path, relative: str, expected_sha256: str, label: str
) -> Path:
    if not relative or relative == "NONE":
        raise EvidenceError(f"{label}: missing artifact path")
    path = (evidence / relative).resolve()
    try:
        path.relative_to(evidence.resolve())
    except ValueError as error:
        raise EvidenceError(f"{label}: artifact escapes evidence directory") from error
    if not path.is_file():
        raise EvidenceError(f"{label}: artifact does not exist: {relative}")
    if not SHA256.fullmatch(expected_sha256) or sha256_file(path) != expected_sha256:
        raise EvidenceError(f"{label}: artifact SHA-256 mismatch")
    return path


def validate_b0_observation(
    path: Path,
    row: dict[str, str],
    fixture_path: str,
    fixture_sha256: str,
    b0_identity: str,
) -> None:
    fields, observations = read_csv(path)
    if set(fields) != B0_FIELDS or len(observations) != 1:
        raise EvidenceError(f"{row['matrix_key']}: malformed B0 observation")
    observation = observations[0]
    expected = {
        "schema_version": B0_SCHEMA,
        "matrix_key": row["matrix_key"],
        "writer_identity": b0_identity,
        "reader_identity": b0_identity,
        "dataset_seed": row["dataset_seed"],
        "dataset_sha256": row["dataset_sha256"],
        "fixture_path": fixture_path,
        "fixture_sha256": fixture_sha256,
        "file_version": "4",
        "status": "PASS",
    }
    for field, value in expected.items():
        if observation.get(field) != value:
            raise EvidenceError(
                f"{row['matrix_key']}: B0 observation mismatch for {field}"
            )
    integer(observation, "raw_row_count", row["matrix_key"])
    if not SHA256.fullmatch(observation.get("raw_result_digest", "")):
        raise EvidenceError(f"{row['matrix_key']}: invalid B0 raw result digest")


def validate_raw(
    raw_path: Path,
    matrix_path: Path,
    source_identity: str,
    missing_path: Path | None = None,
    evidence: Path | None = None,
    b0_identity: str = B0_COMMIT,
) -> dict[str, int]:
    definitions = definition_rows(matrix_path)
    fields, rows = read_csv(raw_path)
    missing_columns = sorted(RAW_FIELDS - set(fields))
    if missing_columns:
        raise EvidenceError(f"raw M6 CSV missing columns: {missing_columns}")
    actual: dict[str, dict[str, str]] = {}
    for row in rows:
        key = row["matrix_key"]
        if key in actual:
            raise EvidenceError(f"duplicate raw matrix key: {key}")
        actual[key] = row
    missing_keys = sorted(set(definitions) - set(actual))
    extra_keys = sorted(set(actual) - set(definitions))
    if missing_path is not None:
        missing_path.parent.mkdir(parents=True, exist_ok=True)
        missing_path.write_text("matrix_key\n" + "\n".join(missing_keys) + ("\n" if missing_keys else ""), encoding="utf-8")
    if missing_keys or extra_keys:
        raise EvidenceError(
            f"M6 key mismatch: missing={len(missing_keys)}, extra={len(extra_keys)}; "
            f"missing keys written to {missing_path}"
        )
    unique_paths: dict[str, set[str]] = {
        "fixture_path": set(),
        "deletion_metadata_path": set(),
        "result_log": set(),
    }
    b0_paths: set[str] = set()
    for key, row in actual.items():
        definition = definitions[key]
        if row["schema_version"] != RAW_SCHEMA:
            raise EvidenceError(f"{key}: wrong raw schema version")
        for field, seen in unique_paths.items():
            if not row[field] or row[field] in seen:
                raise EvidenceError(f"{key}: empty or reused {field}")
            seen.add(row[field])
        if row["source_identity"] != source_identity:
            raise EvidenceError(f"{key}: source identity mismatch")
        if row["file_variant"] != definition["file_format"]:
            raise EvidenceError(f"{key}: file variant mismatch")
        expected_writer = b0_identity if row["file_format"] == "B0_V4" else source_identity
        if row["writer_identity"] != expected_writer:
            raise EvidenceError(f"{key}: writer identity mismatch")
        if row["reader_identity"] != source_identity:
            raise EvidenceError(f"{key}: reader identity mismatch")
        expected_b0_reader = b0_identity if row["file_format"] == "B0_V4" else "NONE"
        if row["b0_reader_identity"] != expected_b0_reader:
            raise EvidenceError(f"{key}: B0 reader identity mismatch")
        if row["file_format"] == "B0_V4":
            if not row["b0_observation_path"] or row["b0_observation_path"] in b0_paths:
                raise EvidenceError(f"{key}: empty or reused B0 observation path")
            b0_paths.add(row["b0_observation_path"])
        try:
            seed = int(row["dataset_seed"])
        except ValueError as error:
            raise EvidenceError(f"{key}: invalid unsigned dataset seed") from error
        if seed < 0 or seed >= 2**64 or not SHA256.fullmatch(row["dataset_sha256"]):
            raise EvidenceError(f"{key}: invalid dataset identity")
        for field in (
            "file_format",
            "encoding",
            "data_type",
            "distribution",
            "aligned",
            "page_count",
            "chunk_count",
            "scan_order",
            "null_density",
            "deletion_shape",
            "query_type",
            "aggregation_kind",
            "aggregation_execution_layer",
            "expected_execution_mode",
        ):
            if row[field] != definition[field]:
                raise EvidenceError(f"{key}: definition/raw mismatch for {field}")
        if row["actual_execution_mode"] != definition["expected_execution_mode"]:
            raise EvidenceError(f"{key}: execution mode mismatch")
        if row["fallback_reason"] != definition["expected_fallback_reason"]:
            raise EvidenceError(f"{key}: fallback reason mismatch")
        if row["input_order"] != "ascending":
            raise EvidenceError(f"{key}: unsupported or unrecorded input order")
        actual_pages = integer(row, "actual_page_count", key)
        actual_chunks = integer(row, "actual_chunk_count", key)
        expected_chunks = int(definition["chunk_count"])
        all_null = definition["null_density"] == "1"
        valid_chunk_shape = (
            actual_chunks in {0, expected_chunks}
            if all_null
            else actual_chunks == expected_chunks
        )
        if not valid_chunk_shape:
            raise EvidenceError(f"{key}: physical chunk shape mismatch")
        if (
            row["file_format"] == "SECURE_V5"
            and definition["aligned"] == "true"
            and actual_chunks > 0
            and actual_pages < int(definition["page_count"])
        ):
            raise EvidenceError(f"{key}: authenticated page shape mismatch")
        expected_rows = integer(row, "expected_row_count", key)
        actual_rows = integer(row, "actual_row_count", key)
        if expected_rows != actual_rows:
            raise EvidenceError(f"{key}: row count mismatch")
        for field in ("expected_result_digest", "actual_result_digest"):
            if not SHA256.fullmatch(row[field]):
                raise EvidenceError(f"{key}: invalid {field}")
        if row["expected_result_digest"] != row["actual_result_digest"]:
            raise EvidenceError(f"{key}: result digest mismatch")
        selected = integer(row, "selected_ciphertext_bytes", key)
        available = integer(row, "available_ciphertext_bytes", key)
        opened = integer(row, "opened_segment_count", key)
        mode = row["actual_execution_mode"]
        if row["file_format"] != "SECURE_V5":
            expected_mode = "LEGACY_V4" if row["file_format"] == "B0_V4" else "FEATURE_OFF_V4"
            if (
                selected
                or available
                or opened
                or mode != expected_mode
                or row["reader_report_mode"] != "FEATURE_OFF_V4"
                or row["selective_basis"] != "NOT_APPLICABLE"
            ):
                raise EvidenceError(f"{key}: v4 row claims authenticated execution")
        elif mode.startswith("AUTHENTICATED_SELECTIVE_"):
            if selected > available or (selected > 0 and opened <= 0):
                raise EvidenceError(f"{key}: invalid selective telemetry")
            if row["reader_report_mode"] != mode or row["selective_basis"] != "DIRECT_ENCODED_COLUMN":
                raise EvidenceError(f"{key}: selective claim lacks public-reader basis")
        elif mode == "AUTHENTICATED_WHOLE_PAGE_FALLBACK":
            if (
                selected != available
                or (available > 0 and opened <= 0)
                or row["fallback_reason"] == "NONE"
                or row["reader_report_mode"] != mode
                or row["selective_basis"] != "NOT_APPLICABLE"
            ):
                raise EvidenceError(f"{key}: invalid authenticated fallback telemetry")
        else:
            raise EvidenceError(f"{key}: secure row has invalid execution mode")
        if row["aggregation_kind"] != "NONE":
            if row["aggregation_execution_layer"] != "ENGINE":
                raise EvidenceError(f"{key}: aggregation did not use ENGINE")
            if row["reader_entrypoint"] != "TsFileReader.aggregate":
                raise EvidenceError(f"{key}: aggregation bypassed the public aggregate entrypoint")
        elif row["aggregation_execution_layer"] != "NOT_APPLICABLE":
            raise EvidenceError(f"{key}: non-aggregation row claims an aggregation layer")
        if row["oracle_execution_layer"] != "HARNESS_REFERENCE":
            raise EvidenceError(f"{key}: independent oracle layer is missing")
        if row["publication_result"] != "PUBLISHED_COMPLETE":
            raise EvidenceError(f"{key}: result was not atomically published")
        if row["reader_entrypoint"] not in {"TsFileReader.query", "TsFileReader.aggregate"}:
            raise EvidenceError(f"{key}: private/non-public reader entrypoint")
        if row["secure_legacy_retry"] != "false":
            raise EvidenceError(f"{key}: secure failure retried a legacy path")
        expected_version = "5" if row["file_format"] == "SECURE_V5" else "4"
        if row["actual_file_version"] != expected_version:
            raise EvidenceError(f"{key}: persisted file version mismatch")
        if row["test_status"] != "PASS" or row["error_category"] != "NONE":
            raise EvidenceError(f"{key}: executor result is not PASS")
        if integer(row, "elapsed_time", key, 1) <= 0:
            raise EvidenceError(f"{key}: elapsed time was not recorded")

        if evidence is not None:
            fixture = verify_row_artifact(
                evidence, row["fixture_path"], row["fixture_sha256"], f"{key} fixture"
            )
            deletion = verify_row_artifact(
                evidence,
                row["deletion_metadata_path"],
                row["deletion_metadata_sha256"],
                f"{key} deletion metadata",
            )
            log = verify_row_artifact(
                evidence, row["result_log"], row["result_log_sha256"], f"{key} result log"
            )
            if fixture.stat().st_size == 0 or log.stat().st_size == 0:
                raise EvidenceError(f"{key}: empty fixture or result log")
            expected_kind = "IOTDB_MODS2_EMPTY" if row["deletion_shape"] == "none" else "IOTDB_MODS2"
            if row["deletion_metadata_kind"] != expected_kind:
                raise EvidenceError(f"{key}: deletion metadata kind mismatch")
            if row["deletion_shape"] == "none" and deletion.stat().st_size != 0:
                raise EvidenceError(f"{key}: no-deletion row has nonempty metadata")
            if row["deletion_shape"] != "none" and deletion.stat().st_size == 0:
                raise EvidenceError(f"{key}: deletion row has empty metadata")
            if row["file_format"] == "B0_V4":
                observation = verify_row_artifact(
                    evidence,
                    row["b0_observation_path"],
                    row["b0_observation_sha256"],
                    f"{key} B0 observation",
                )
                validate_b0_observation(
                    observation,
                    row,
                    row["fixture_path"],
                    row["fixture_sha256"],
                    b0_identity,
                )
            elif (
                row["b0_observation_path"] != "NONE"
                or row["b0_observation_sha256"] != EMPTY_SHA256
            ):
                raise EvidenceError(f"{key}: non-B0 row claims a B0 observation")
    return {"keys": len(actual), "missing": 0, "extra": 0}


def validate_surefire(path: Path) -> None:
    try:
        suite = ET.parse(path).getroot()
    except (OSError, ET.ParseError) as error:
        raise EvidenceError(f"invalid Surefire XML: {path}") from error
    if int(suite.attrib.get("tests", "0")) != 1:
        raise EvidenceError(f"Surefire XML must contain exactly one executor test: {path.name}")
    for field in ("failures", "errors", "skipped"):
        if int(suite.attrib.get(field, "-1")) != 0:
            raise EvidenceError(f"Surefire {field} is nonzero: {path.name}")


def run_reference(evidence: Path, name: str, identity: str, kind: str) -> dict[str, Any]:
    run: dict[str, Any] = {
        "kind": kind,
        "source_identity": identity,
        "exit_status": int(
            (evidence / f"maven-exit-status/{name}.txt").read_text().strip()
        ),
        "exit_status_file": artifact_ref(evidence, f"maven-exit-status/{name}.txt"),
        "log": artifact_ref(evidence, f"{name}-maven.log"),
    }
    if kind == "test":
        run["xml"] = artifact_ref(evidence, f"surefire-reports/{name}.xml")
        run["txt"] = artifact_ref(evidence, f"surefire-reports/{name}.txt")
    return run


def build_manifest(evidence: Path) -> Path:
    evidence = evidence.resolve()
    source_manifest = M7.validate_source_manifest(evidence / "source-identity/source-manifest.json")
    identity = str(source_manifest["identity_sha256"])
    config = load_json(evidence / "run-config.json")
    if config.get("schema") != RUN_CONFIG_SCHEMA:
        raise EvidenceError("unsupported run configuration")
    shard_count = int(config.get("shard_count", 0))
    if shard_count <= 0:
        raise EvidenceError("invalid shard count")
    completed: list[int] = []
    for shard in range(shard_count):
        required = (
            evidence / f"m6-p0-results-shard-{shard}-of-{shard_count}.csv",
            evidence / f"b0-observations-shard-{shard}-of-{shard_count}.csv",
            evidence / f"source-identity-before-shard-{shard}.txt",
            evidence / f"source-identity-after-shard-{shard}.txt",
            evidence / f"b0-runtime/shard-{shard}.json",
            evidence / f"b0-worktree-cleanup/shard-{shard}.txt",
            evidence / f"final-tsfile-runtime-shard-{shard}.sha256",
        )
        names = (
            f"tsfile-package-shard-{shard}",
            f"tsfile-install-shard-{shard}",
            f"b0-shard-{shard}",
            f"executor-shard-{shard}",
        )
        if all(path.is_file() for path in required) and all(
            (evidence / f"maven-exit-status/{name}.txt").is_file() for name in names
        ):
            completed.append(shard)
    runs: dict[str, Any] = {}
    for shard in completed:
        for prefix, kind in (
            ("tsfile-package", "build"),
            ("tsfile-install", "build"),
            ("b0", "test"),
            ("executor", "test"),
        ):
            name = f"{prefix}-shard-{shard}"
            runs[name] = run_reference(evidence, name, identity, kind)
    manifest = {
        "schema": RUN_SCHEMA,
        "created_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source_identity": identity,
        "b0_identity": (evidence / "b0-identity.txt").read_text().strip(),
        "shard_count": shard_count,
        "completed_shards": completed,
        "run_config": artifact_ref(evidence, "run-config.json"),
        "source_manifest": artifact_ref(evidence, "source-identity/source-manifest.json"),
        "identity_checks": {
            name: artifact_ref(evidence, name)
            for shard in completed
            for name in (
                f"source-identity-before-shard-{shard}.txt",
                f"source-identity-after-shard-{shard}.txt",
            )
        },
        "b0_identity_file": artifact_ref(evidence, "b0-identity.txt"),
        "final_identity_file": artifact_ref(evidence, "final-tree-identity.txt"),
        "matrix": artifact_ref(evidence, "M6_P0_MATRIX.csv"),
        "raw": (
            artifact_ref(evidence, "m6-p0-results.csv")
            if (evidence / "m6-p0-results.csv").is_file()
            else None
        ),
        "runs": runs,
        "shard_results": {
            str(shard): artifact_ref(
                evidence, f"m6-p0-results-shard-{shard}-of-{shard_count}.csv"
            )
            for shard in completed
        },
        "b0_observations": {
            str(shard): artifact_ref(
                evidence, f"b0-observations-shard-{shard}-of-{shard_count}.csv"
            )
            for shard in completed
        },
        "b0_runtime": {
            str(shard): artifact_ref(evidence, f"b0-runtime/shard-{shard}.json")
            for shard in completed
        },
        "b0_worktree_cleanup": {
            str(shard): artifact_ref(
                evidence, f"b0-worktree-cleanup/shard-{shard}.txt"
            )
            for shard in completed
        },
        "final_tsfile_runtime": {
            str(shard): artifact_ref(
                evidence, f"final-tsfile-runtime-shard-{shard}.sha256"
            )
            for shard in completed
        },
        "commands_log": artifact_ref(evidence, "commands.log"),
        "environment": {name: artifact_ref(evidence, name) for name in ENVIRONMENT_FILES},
    }
    output = evidence / "run-manifest.json"
    output.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return output


def validate_checksums(evidence: Path) -> None:
    path = evidence / "checksums.sha256"
    if not path.is_file():
        raise EvidenceError("missing checksums.sha256")
    listed: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if "  " not in line:
            raise EvidenceError("malformed checksums.sha256")
        digest, relative = line.split("  ", 1)
        relative = relative.removeprefix("./")
        if relative in listed or not SHA256.fullmatch(digest):
            raise EvidenceError(f"duplicate or invalid checksum row: {relative}")
        listed[relative] = digest
    expected = {
        item.relative_to(evidence).as_posix()
        for item in evidence.rglob("*")
        if item.is_file() and item.name != "checksums.sha256"
    }
    if set(listed) != expected:
        raise EvidenceError(
            f"checksum inventory mismatch: missing={sorted(expected-set(listed))}, "
            f"extra={sorted(set(listed)-expected)}"
        )
    for relative, digest in listed.items():
        if sha256_file(evidence / relative) != digest:
            raise EvidenceError(f"checksum mismatch: {relative}")


def collect_shards(
    evidence: Path, matrix_path: Path, shard_count: int
) -> tuple[list[str], list[dict[str, str]], list[str], list[str]]:
    definitions = definition_rows(matrix_path)
    ordered_keys = list(definitions)
    key_indexes = {key: index for index, key in enumerate(ordered_keys)}
    result_header: list[str] | None = None
    result_rows: dict[str, dict[str, str]] = {}
    b0_keys: set[str] = set()
    missing_shards: list[str] = []
    for shard in range(shard_count):
        result_path = evidence / f"m6-p0-results-shard-{shard}-of-{shard_count}.csv"
        b0_path = evidence / f"b0-observations-shard-{shard}-of-{shard_count}.csv"
        if not result_path.is_file() or not b0_path.is_file():
            missing_shards.append(str(shard))
            continue
        fields, rows = read_csv(result_path)
        if result_header is None:
            result_header = fields
        elif fields != result_header:
            raise EvidenceError(f"shard {shard}: result CSV header mismatch")
        for row in rows:
            key = row.get("matrix_key", "")
            if key not in definitions:
                raise EvidenceError(f"shard {shard}: unknown matrix key {key}")
            if key_indexes[key] % shard_count != shard:
                raise EvidenceError(f"shard {shard}: matrix key belongs to another shard: {key}")
            if key in result_rows:
                raise EvidenceError(f"duplicate matrix key across shards: {key}")
            result_rows[key] = row
        b0_fields, observations = read_csv(b0_path)
        if set(b0_fields) != B0_FIELDS:
            raise EvidenceError(f"shard {shard}: B0 observation header mismatch")
        for observation in observations:
            key = observation.get("matrix_key", "")
            if key not in definitions or definitions[key]["file_format"] != "B0_V4":
                raise EvidenceError(f"shard {shard}: invalid B0 observation key {key}")
            if key_indexes[key] % shard_count != shard:
                raise EvidenceError(f"shard {shard}: B0 key belongs to another shard: {key}")
            if key in b0_keys:
                raise EvidenceError(f"duplicate B0 observation key: {key}")
            b0_keys.add(key)
    expected_b0 = {
        key for key, definition in definitions.items() if definition["file_format"] == "B0_V4"
    }
    missing_keys = [key for key in ordered_keys if key not in result_rows]
    if not missing_shards and b0_keys != expected_b0:
        raise EvidenceError(
            f"B0 observation key mismatch: missing={len(expected_b0-b0_keys)}, "
            f"extra={len(b0_keys-expected_b0)}"
        )
    ordered_rows = [result_rows[key] for key in ordered_keys if key in result_rows]
    return result_header or sorted(RAW_FIELDS), ordered_rows, missing_keys, missing_shards


def merge_shards(
    evidence: Path, matrix_path: Path, shard_count: int, missing_path: Path
) -> dict[str, Any]:
    fields, rows, missing_keys, missing_shards = collect_shards(
        evidence.resolve(), matrix_path.resolve(), shard_count
    )
    missing_path.parent.mkdir(parents=True, exist_ok=True)
    missing_path.write_text(
        "matrix_key\n" + "\n".join(missing_keys) + ("\n" if missing_keys else ""),
        encoding="utf-8",
    )
    complete = not missing_keys and not missing_shards
    if complete:
        output = evidence / "m6-p0-results.csv"
        with output.open("w", newline="", encoding="utf-8") as target:
            writer = csv.DictWriter(target, fieldnames=fields)
            writer.writeheader()
            writer.writerows(rows)
    return {
        "complete": complete,
        "rows": len(rows),
        "missing_keys": len(missing_keys),
        "missing_shards": missing_shards,
    }


def source_file_sha256(source_manifest: dict[str, Any], relative: str) -> str:
    for item in source_manifest.get("files", []):
        if isinstance(item, dict) and item.get("path") == relative:
            digest = str(item.get("sha256", ""))
            if SHA256.fullmatch(digest):
                return digest
    raise EvidenceError(f"source manifest does not bind executor source: {relative}")


def validate_run(
    evidence: Path, missing_path: Path | None, require_checksums: bool = True
) -> dict[str, Any]:
    evidence = evidence.resolve()
    manifest = load_json(evidence / "run-manifest.json")
    if manifest.get("schema") != RUN_SCHEMA:
        raise EvidenceError("unsupported run manifest schema")
    identity = str(manifest.get("source_identity", ""))
    if not SHA256.fullmatch(identity):
        raise EvidenceError("invalid source identity")
    source_path = verify_ref(evidence, manifest.get("source_manifest"), "source manifest")
    source = M7.validate_source_manifest(source_path)
    if source["identity_sha256"] != identity:
        raise EvidenceError("source/run identity mismatch")
    config_path = verify_ref(evidence, manifest.get("run_config"), "run configuration")
    config = load_json(config_path)
    if config.get("schema") != RUN_CONFIG_SCHEMA:
        raise EvidenceError("unsupported run configuration")
    shard_count = int(config.get("shard_count", 0))
    if shard_count <= 0 or int(manifest.get("shard_count", 0)) != shard_count:
        raise EvidenceError("run manifest/config shard count mismatch")
    b0_identity = str(manifest.get("b0_identity", ""))
    if config.get("source_identity") != identity:
        raise EvidenceError("run configuration source identity mismatch")
    if b0_identity != B0_COMMIT or config.get("b0_identity") != B0_COMMIT:
        raise EvidenceError("frozen B0 identity mismatch")
    if verify_ref(evidence, manifest.get("b0_identity_file"), "B0 identity").read_text().strip() != B0_COMMIT:
        raise EvidenceError("B0 identity artifact mismatch")
    if verify_ref(evidence, manifest.get("final_identity_file"), "final identity").read_text().strip() != identity:
        raise EvidenceError("final identity artifact mismatch")
    expected_shards = list(range(shard_count))
    if manifest.get("completed_shards") != expected_shards:
        completed = manifest.get("completed_shards", [])
        raise EvidenceError(
            f"shard set incomplete: completed={len(completed)}, expected={shard_count}"
        )
    checks = manifest.get("identity_checks")
    expected_checks = {
        f"source-identity-{phase}-shard-{shard}.txt"
        for shard in expected_shards
        for phase in ("before", "after")
    }
    if not isinstance(checks, dict) or set(checks) != expected_checks:
        raise EvidenceError("source identity check set mismatch")
    for name, reference in checks.items():
        if verify_ref(evidence, reference, name).read_text().strip() != identity:
            raise EvidenceError(f"identity check mismatch: {name}")
    matrix = verify_ref(evidence, manifest.get("matrix"), "matrix")
    if config.get("matrix_sha256") != sha256_file(matrix):
        raise EvidenceError("run configuration matrix SHA-256 mismatch")
    raw = verify_ref(evidence, manifest.get("raw"), "raw")
    runs = manifest.get("runs")
    expected_runs = {
        f"{prefix}-shard-{shard}"
        for shard in expected_shards
        for prefix in ("tsfile-package", "tsfile-install", "b0", "executor")
    }
    if not isinstance(runs, dict) or set(runs) != expected_runs:
        raise EvidenceError("run set mismatch")
    for name, run in runs.items():
        if not isinstance(run, dict) or run.get("source_identity") != identity:
            raise EvidenceError(f"{name}: source identity mismatch")
        if int(run.get("exit_status", -1)) != 0:
            raise EvidenceError(f"{name}: Maven exit is nonzero")
        status = verify_ref(evidence, run.get("exit_status_file"), f"{name} exit")
        if status.read_text().strip() != "0":
            raise EvidenceError(f"{name}: exit status artifact is nonzero")
        log = verify_ref(evidence, run.get("log"), f"{name} log")
        log_text = log.read_text(encoding="utf-8", errors="replace")
        if "BUILD SUCCESS" not in log_text:
            raise EvidenceError(f"{name}: full Maven log lacks BUILD SUCCESS")
        expected_kind = "test" if name.startswith(("b0-", "executor-")) else "build"
        if run.get("kind") != expected_kind:
            raise EvidenceError(f"{name}: wrong Maven run kind")
        if expected_kind == "test":
            validate_surefire(verify_ref(evidence, run.get("xml"), f"{name} XML"))
            txt = verify_ref(evidence, run.get("txt"), f"{name} TXT")
            if "Failures: 0, Errors: 0, Skipped: 0" not in txt.read_text(errors="replace"):
                raise EvidenceError(f"{name}: Surefire TXT is not clean")
            if "M6P0PublicExecutorTest" not in log_text:
                raise EvidenceError(f"{name}: Maven log does not show the public executor")
        elif set(run) != {
            "kind",
            "source_identity",
            "exit_status",
            "exit_status_file",
            "log",
        }:
            raise EvidenceError(f"{name}: build run has unexpected report fields")

    shard_results = manifest.get("shard_results")
    b0_observations = manifest.get("b0_observations")
    b0_runtime = manifest.get("b0_runtime")
    cleanup = manifest.get("b0_worktree_cleanup")
    runtime_jars = manifest.get("final_tsfile_runtime")
    expected_indexes = {str(shard) for shard in expected_shards}
    for label, value in (
        ("shard results", shard_results),
        ("B0 observations", b0_observations),
        ("B0 runtime", b0_runtime),
        ("B0 cleanup", cleanup),
        ("final TsFile runtime", runtime_jars),
    ):
        if not isinstance(value, dict) or set(value) != expected_indexes:
            raise EvidenceError(f"{label} set mismatch")
    executor_relative = (
        "iotdb/iotdb-core/datanode/src/test/java/org/apache/tsfile/benchmark/"
        "confidential/M6P0PublicExecutorTest.java"
    )
    executor_sha256 = source_file_sha256(source, executor_relative)
    for shard in expected_shards:
        index = str(shard)
        verify_ref(evidence, shard_results[index], f"shard {shard} results")
        verify_ref(evidence, b0_observations[index], f"shard {shard} B0 observations")
        runtime_path = verify_ref(evidence, b0_runtime[index], f"shard {shard} B0 runtime")
        runtime = load_json(runtime_path)
        if runtime.get("b0_commit") != B0_COMMIT:
            raise EvidenceError(f"shard {shard}: B0 runtime commit mismatch")
        if runtime.get("executor_source_sha256") != executor_sha256:
            raise EvidenceError(f"shard {shard}: B0 executor source mismatch")
        for field in (
            "compiled_test_sha256",
            "b0_reader_class_sha256",
            "b0_writer_class_sha256",
        ):
            if not SHA256.fullmatch(str(runtime.get(field, ""))):
                raise EvidenceError(f"shard {shard}: invalid B0 class identity: {field}")
        worktree = Path(str(runtime.get("worktree", "")))
        if not worktree.is_absolute() or worktree.exists():
            raise EvidenceError(f"shard {shard}: detached B0 worktree was not cleaned")
        classpath_root = Path(str(runtime.get("classpath_root", "")))
        expected_classpath = worktree / "tsfile/java/tsfile/target/classes"
        if classpath_root != expected_classpath or classpath_root.exists():
            raise EvidenceError(f"shard {shard}: B0 classpath/cleanup mismatch")
        b0_log = verify_ref(evidence, runs[f"b0-shard-{shard}"]["log"], f"shard {shard} B0 log")
        if str(worktree) not in b0_log.read_text(encoding="utf-8", errors="replace"):
            raise EvidenceError(f"shard {shard}: B0 Maven log is not bound to detached worktree")
        cleanup_path = verify_ref(evidence, cleanup[index], f"shard {shard} B0 cleanup")
        cleanup_text = cleanup_path.read_text(encoding="utf-8")
        if "removed=true" not in cleanup_text or f"worktree={worktree}" not in cleanup_text:
            raise EvidenceError(f"shard {shard}: B0 cleanup proof mismatch")
        runtime_digest = verify_ref(
            evidence, runtime_jars[index], f"shard {shard} final TsFile runtime"
        ).read_text().strip()
        if not SHA256.fullmatch(runtime_digest):
            raise EvidenceError(f"shard {shard}: invalid final TsFile runtime SHA-256")
    commands = verify_ref(evidence, manifest.get("commands_log"), "commands log")
    if commands.stat().st_size == 0:
        raise EvidenceError("commands.log is empty")
    environment = manifest.get("environment")
    if not isinstance(environment, dict) or set(environment) != set(ENVIRONMENT_FILES):
        raise EvidenceError("environment set mismatch")
    for name, reference in environment.items():
        if verify_ref(evidence, reference, name).stat().st_size == 0:
            raise EvidenceError(f"empty environment artifact: {name}")
    _, _, missing_keys, missing_shards = collect_shards(evidence, matrix, shard_count)
    if missing_keys or missing_shards:
        raise EvidenceError(
            f"shard merge incomplete: missing_keys={len(missing_keys)}, "
            f"missing_shards={missing_shards}"
        )
    result = validate_raw(
        raw, matrix, identity, missing_path, evidence=evidence, b0_identity=b0_identity
    )
    if require_checksums:
        validate_checksums(evidence)
    return {"source_identity": identity, **result}


def write_summary(path: Path, result: dict[str, Any]) -> None:
    path.write_text(
        "\n".join(
            (
                "# M6 P0 host validation",
                "",
                "Overall: **PASS**",
                "",
                f"- Source identity: `{result['source_identity']}`",
                f"- Exact validated matrix keys: {result['keys']}",
                "- Public query and production ENGINE aggregation results matched the oracle.",
                "- This is not an M8 full-profile or any G1/G2/G3/G4 decision.",
                "",
            )
        ),
        encoding="utf-8",
    )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    build = sub.add_parser("build-run-manifest")
    build.add_argument("--evidence-dir", required=True, type=Path)
    merge = sub.add_parser("merge-shards")
    merge.add_argument("--evidence-dir", required=True, type=Path)
    merge.add_argument("--matrix", required=True, type=Path)
    merge.add_argument("--shard-count", required=True, type=int)
    merge.add_argument("--missing-keys", required=True, type=Path)
    analyze = sub.add_parser("analyze")
    analyze.add_argument("--evidence-dir", required=True, type=Path)
    analyze.add_argument("--missing-keys", type=Path)
    analyze.add_argument("--output-md", type=Path)
    analyze.add_argument("--skip-checksums", action="store_true")
    return parser.parse_args()


def main() -> int:
    arguments = parse_args()
    if arguments.command == "build-run-manifest":
        print(build_manifest(arguments.evidence_dir))
        return 0
    if arguments.command == "merge-shards":
        result = merge_shards(
            arguments.evidence_dir,
            arguments.matrix,
            arguments.shard_count,
            arguments.missing_keys,
        )
        print(json.dumps(result, sort_keys=True))
        return 0 if result["complete"] else 4
    result = validate_run(
        arguments.evidence_dir, arguments.missing_keys, not arguments.skip_checksums
    )
    if arguments.output_md:
        write_summary(arguments.output_md, result)
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (EvidenceError, M7.EvidenceError) as error:
        print(f"M6 P0 evidence rejected: {error}", file=sys.stderr)
        raise SystemExit(3)
