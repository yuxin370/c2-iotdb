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

"""Build and strictly validate dedicated-host M7 OS/power-loss evidence."""

from __future__ import annotations

import argparse
import csv
import hashlib
import importlib.util
import json
import re
import struct
import sys
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path, PurePosixPath
from typing import Any


SCRIPT_DIRECTORY = Path(__file__).resolve().parent
M7_ANALYZER_PATH = SCRIPT_DIRECTORY / "analyze_m7_host_validation.py"
# The shared source validator accepts sealed v1 packages and output-location-invariant v2 packages.
M7_SPEC = importlib.util.spec_from_file_location("analyze_m7_host_validation", M7_ANALYZER_PATH)
if M7_SPEC is None or M7_SPEC.loader is None:
    raise RuntimeError(f"cannot load {M7_ANALYZER_PATH}")
M7 = importlib.util.module_from_spec(M7_SPEC)
M7_SPEC.loader.exec_module(M7)

CASE_SCHEMA = "ccdb-m7-powerloss-case-evidence-v1"
RUN_SCHEMA = "ccdb-m7-powerloss-host-validation-v1"
PLAN_SCHEMA = "ccdb-m7-powerloss-plan-v1"
RESULT_SCHEMA = "CCDB-M7-POWERLOSS-RESULT-1"
ATTESTATION_SCHEMA = "ccdb-m7-powerloss-host-attestation-v1"
REACHED_SCHEMA = "ccdb-m7-powerloss-reached-v1"
SHA256 = re.compile(r"^[0-9a-f]{64}$")
BOUNDARIES = (
    "BEFORE_CRYPTO_HEADER_FORCE",
    "AFTER_CRYPTO_HEADER_FORCE",
    "BEFORE_EPOCH_RESERVATION_FORCE",
    "AFTER_EPOCH_RESERVATION_FORCE",
    "BEFORE_PAGE_CONTAINER_FORCE",
    "AFTER_PAGE_CONTAINER_FORCE",
    "BEFORE_STANDARD_METADATA_FORCE",
    "AFTER_STANDARD_METADATA_FORCE",
    "BEFORE_MANIFEST_FORCE",
    "AFTER_MANIFEST_FORCE",
    "BEFORE_ATOMIC_REPLACEMENT",
    "AFTER_ATOMIC_REPLACEMENT",
)
RECOVERY_COLUMNS = (
    "schema_version",
    "case_id",
    "force_boundary",
    "source_identity",
    "file_sha256",
    "environment_before_sha256",
    "environment_after_sha256",
    "last_expected_committed_generation",
    "reopened_generation",
    "key_epoch",
    "file_version",
    "expected_row_count",
    "actual_row_count",
    "expected_result_digest",
    "actual_result_digest",
    "nonce_use_count",
    "nonce_duplicate_count",
    "nonce_unique",
    "uncommitted_rows_visible",
    "legacy_downgrade_attempted",
    "inspector_status",
    "final_result",
    "error_category",
)
REQUIRED_CASE_FILES = {
    "boundary-reached.json",
    "case-plan.properties",
    "commands.log",
    "environment-after.txt",
    "environment-before.txt",
    "guest-workload-state.log",
    "host-console.log",
    "host-interruption-attestation.json",
    "inspector.json",
    "maven-exit-status/recovery.txt",
    "recovery-maven.log",
    "recovery.csv",
    "source-identity-after-recovery.txt",
    "source-identity.txt",
    "source-identity/source-manifest.json",
    "surefire-reports/M7PowerLossGuestHarnessTest.txt",
    "surefire-reports/TEST-M7PowerLossGuestHarnessTest.xml",
    "target.tsfile",
    "workload-maven.log",
}


class EvidenceError(Exception):
    pass


def case_id(boundary: str) -> str:
    return "pl-" + boundary.lower().replace("_", "-")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def artifact_ref(root: Path, path: Path) -> dict[str, Any]:
    relative = path.resolve().relative_to(root.resolve()).as_posix()
    return {"path": relative, "length": path.stat().st_size, "sha256": sha256_file(path)}


def safe_path(root: Path, relative: str) -> Path:
    logical = PurePosixPath(relative)
    if logical.is_absolute() or ".." in logical.parts or not logical.parts:
        raise EvidenceError(f"unsafe artifact path: {relative}")
    path = (root / logical).resolve()
    try:
        path.relative_to(root.resolve())
    except ValueError as error:
        raise EvidenceError(f"artifact escapes root: {relative}") from error
    return path


def verify_ref(root: Path, reference: dict[str, Any], label: str) -> Path:
    if set(reference) != {"path", "length", "sha256"}:
        raise EvidenceError(f"{label}: malformed artifact reference")
    path = safe_path(root, str(reference["path"]))
    if not path.is_file() or path.is_symlink():
        raise EvidenceError(f"{label}: missing or unsafe file {path}")
    if path.stat().st_size != reference["length"] or sha256_file(path) != reference["sha256"]:
        raise EvidenceError(f"{label}: length or digest mismatch")
    return path


def read_properties(path: Path) -> dict[str, str]:
    result: dict[str, str] = {}
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if "=" not in line:
            raise EvidenceError(f"{path}: malformed property at line {number}")
        key, value = line.split("=", 1)
        if not key or key in result:
            raise EvidenceError(f"{path}: empty or duplicate property at line {number}")
        result[key] = value
    return result


def read_single_csv(path: Path) -> dict[str, str]:
    with path.open(newline="", encoding="utf-8") as source:
        reader = csv.DictReader(source)
        if tuple(reader.fieldnames or ()) != RECOVERY_COLUMNS:
            raise EvidenceError(f"{path}: recovery schema mismatch")
        rows = list(reader)
    if len(rows) != 1:
        raise EvidenceError(f"{path}: expected exactly one recovery row")
    if any(value is None or value == "" for value in rows[0].values()):
        raise EvidenceError(f"{path}: empty recovery field")
    return rows[0]


def positive_integer(value: str, label: str, allow_zero: bool = False) -> int:
    try:
        parsed = int(value)
    except ValueError as error:
        raise EvidenceError(f"{label}: invalid integer") from error
    minimum = 0 if allow_zero else 1
    if parsed < minimum:
        raise EvidenceError(f"{label}: integer below minimum")
    return parsed


def deterministic_result_digest(rows: int) -> str:
    digest = hashlib.sha256()
    for position in range(rows):
        digest.update(struct.pack(">q", position))
        digest.update(struct.pack(">i", position * 3))
    return digest.hexdigest()


def validate_environment(
    path: Path,
    label: str,
    phase: str,
    expected_case: str,
    boundary: str,
    source_identity: str,
) -> None:
    text = path.read_text(encoding="utf-8", errors="strict")
    expected_properties = (
        "schema=ccdb-m7-powerloss-environment-v1",
        f"phase={phase}",
        f"case_id={expected_case}",
        f"force_boundary={boundary}",
        f"source_identity={source_identity}",
    )
    if any(value not in text.splitlines() for value in expected_properties):
        raise EvidenceError(f"{label}: environment identity mismatch")
    for token in (
        "kernel_begin",
        "filesystem_begin",
        "mount_begin",
        "storage_begin",
        "memory_begin",
        "java_begin",
        "maven_begin",
    ):
        if token not in text:
            raise EvidenceError(f"{label}: missing {token}")


def validate_attestation(path: Path, expected_case: str, boundary: str) -> None:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise EvidenceError(f"invalid host interruption attestation: {path}") from error
    required = {
        "schema",
        "case_id",
        "force_boundary",
        "project_approval_id",
        "dedicated_disposable_host_or_vm",
        "clean_snapshot_id",
        "host_or_hypervisor",
        "virtual_disk_and_cache_mode",
        "interruption_method_description",
        "interruption_utc",
        "executed_by",
        "evidence_collector",
    }
    if set(value) != required:
        raise EvidenceError(f"{expected_case}: attestation fields mismatch")
    if value["schema"] != ATTESTATION_SCHEMA:
        raise EvidenceError(f"{expected_case}: attestation schema mismatch")
    if value["case_id"] != expected_case or value["force_boundary"] != boundary:
        raise EvidenceError(f"{expected_case}: attestation case mismatch")
    if value["dedicated_disposable_host_or_vm"] is not True:
        raise EvidenceError(f"{expected_case}: dedicated disposable host was not attested")
    for field in required - {"dedicated_disposable_host_or_vm"}:
        if not isinstance(value[field], str) or not value[field].strip():
            raise EvidenceError(f"{expected_case}: empty attestation field {field}")
    try:
        datetime.fromisoformat(value["interruption_utc"].replace("Z", "+00:00"))
    except ValueError as error:
        raise EvidenceError(f"{expected_case}: invalid interruption timestamp") from error


def validate_surefire(path: Path) -> None:
    try:
        root = ET.parse(path).getroot()
    except (OSError, ET.ParseError) as error:
        raise EvidenceError(f"invalid Surefire XML: {path}") from error
    values = {name: int(root.attrib.get(name, "-1")) for name in ("tests", "failures", "errors", "skipped")}
    if values != {"tests": 1, "failures": 0, "errors": 0, "skipped": 0}:
        raise EvidenceError(f"unexpected Surefire counts: {path}: {values}")


def validate_case(case_directory: Path, require_manifest: bool = True) -> dict[str, str]:
    if not case_directory.is_dir() or case_directory.is_symlink():
        raise EvidenceError(f"invalid case directory: {case_directory}")
    all_files = {
        path.relative_to(case_directory).as_posix()
        for path in case_directory.rglob("*")
        if path.is_file()
    }
    missing_files = sorted(REQUIRED_CASE_FILES - all_files)
    if missing_files:
        raise EvidenceError(f"{case_directory.name}: missing required files: {missing_files}")
    if "workload-exit-status.txt" in all_files:
        raise EvidenceError(f"{case_directory.name}: workload completed instead of being interrupted")

    source_manifest_path = case_directory / "source-identity/source-manifest.json"
    source_manifest = M7.validate_source_manifest(source_manifest_path)
    source_identity = str(source_manifest["identity_sha256"])
    for relative in ("source-identity.txt", "source-identity-after-recovery.txt"):
        if (case_directory / relative).read_text(encoding="utf-8").strip() != source_identity:
            raise EvidenceError(f"{case_directory.name}: source identity mismatch in {relative}")

    plan = read_properties(case_directory / "case-plan.properties")
    required_plan = {
        "schema",
        "case_id",
        "force_boundary",
        "source_identity",
        "operation",
        "target_file",
        "environment_before_sha256",
        "last_expected_committed_generation",
        "expected_row_count",
        "expected_result_digest",
        "uncommitted_row_start",
        "uncommitted_row_end",
    }
    if set(plan) != required_plan or plan["schema"] != PLAN_SCHEMA:
        raise EvidenceError(f"{case_directory.name}: plan schema mismatch")
    boundary = plan["force_boundary"]
    if boundary not in BOUNDARIES:
        raise EvidenceError(f"{case_directory.name}: unknown force boundary")
    expected_case = case_id(boundary)
    if case_directory.name != expected_case or plan["case_id"] != expected_case:
        raise EvidenceError(f"{case_directory.name}: case id does not match force boundary")
    expected_operation = "rewrap" if "CRYPTO_HEADER" in boundary else "append"
    if plan["operation"] != expected_operation or plan["target_file"] != "target.tsfile":
        raise EvidenceError(f"{expected_case}: operation or target mismatch")
    if plan["source_identity"] != source_identity:
        raise EvidenceError(f"{expected_case}: plan source identity mismatch")
    if not SHA256.fullmatch(plan["environment_before_sha256"]):
        raise EvidenceError(f"{expected_case}: invalid before-environment digest")

    marker = json.loads((case_directory / "boundary-reached.json").read_text(encoding="utf-8"))
    if set(marker) != {"schema", "case_id", "force_boundary", "source_identity", "pid", "reached_utc"}:
        raise EvidenceError(f"{expected_case}: reached marker fields mismatch")
    if (
        marker["schema"] != REACHED_SCHEMA
        or marker["case_id"] != expected_case
        or marker["force_boundary"] != boundary
        or marker["source_identity"] != source_identity
        or not isinstance(marker["pid"], int)
        or marker["pid"] <= 0
    ):
        raise EvidenceError(f"{expected_case}: reached marker mismatch")
    try:
        datetime.fromisoformat(str(marker["reached_utc"]).replace("Z", "+00:00"))
    except ValueError as error:
        raise EvidenceError(f"{expected_case}: invalid reached timestamp") from error
    state = (case_directory / "guest-workload-state.log").read_text(encoding="utf-8")
    for value in (boundary, expected_case, source_identity, "logs_flushed=true"):
        if value not in state:
            raise EvidenceError(f"{expected_case}: incomplete forced workload state")

    before = case_directory / "environment-before.txt"
    after = case_directory / "environment-after.txt"
    validate_environment(
        before,
        f"{expected_case} environment before",
        "before-interruption",
        expected_case,
        boundary,
        source_identity,
    )
    validate_environment(
        after,
        f"{expected_case} environment after",
        "after-recovery",
        expected_case,
        boundary,
        source_identity,
    )
    if sha256_file(before) != plan["environment_before_sha256"]:
        raise EvidenceError(f"{expected_case}: before-environment digest mismatch")

    row = read_single_csv(case_directory / "recovery.csv")
    if (
        row["schema_version"] != RESULT_SCHEMA
        or row["case_id"] != expected_case
        or row["force_boundary"] != boundary
        or row["source_identity"] != source_identity
    ):
        raise EvidenceError(f"{expected_case}: recovery identity mismatch")
    target = case_directory / "target.tsfile"
    if row["file_sha256"] != sha256_file(target):
        raise EvidenceError(f"{expected_case}: target digest mismatch")
    if row["environment_before_sha256"] != sha256_file(before) or row[
        "environment_after_sha256"
    ] != sha256_file(after):
        raise EvidenceError(f"{expected_case}: recovery environment binding mismatch")
    expected_generation = 2 if boundary == "AFTER_ATOMIC_REPLACEMENT" else 1
    expected_rows = 96 if boundary == "AFTER_ATOMIC_REPLACEMENT" else 64
    expected_digest = deterministic_result_digest(expected_rows)
    if (
        plan["last_expected_committed_generation"] != str(expected_generation)
        or plan["expected_row_count"] != str(expected_rows)
        or plan["expected_result_digest"] != expected_digest
        or plan["uncommitted_row_start"] != "64"
        or plan["uncommitted_row_end"] != "96"
    ):
        raise EvidenceError(f"{expected_case}: deterministic plan mismatch")
    if positive_integer(row["last_expected_committed_generation"], expected_case) != expected_generation:
        raise EvidenceError(f"{expected_case}: wrong expected generation")
    if positive_integer(row["reopened_generation"], expected_case) != expected_generation:
        raise EvidenceError(f"{expected_case}: reopened generation mismatch")
    if positive_integer(row["expected_row_count"], expected_case) != expected_rows:
        raise EvidenceError(f"{expected_case}: wrong expected row count")
    if row["expected_row_count"] != row["actual_row_count"]:
        raise EvidenceError(f"{expected_case}: row count mismatch")
    if (
        row["expected_result_digest"] != expected_digest
        or row["actual_result_digest"] != expected_digest
    ):
        raise EvidenceError(f"{expected_case}: result digest mismatch")
    if (
        row["file_version"] != "5"
        or positive_integer(row["key_epoch"], expected_case) != expected_generation
    ):
        raise EvidenceError(f"{expected_case}: file is not a valid v5 generation")
    if positive_integer(row["nonce_use_count"], expected_case) < 1:
        raise EvidenceError(f"{expected_case}: nonce audit is empty")
    if positive_integer(row["nonce_duplicate_count"], expected_case, allow_zero=True) != 0:
        raise EvidenceError(f"{expected_case}: duplicate nonce")
    expected_values = {
        "nonce_unique": "true",
        "uncommitted_rows_visible": "false",
        "legacy_downgrade_attempted": "false",
        "inspector_status": "COMPLETE_AND_VERIFIED",
        "final_result": "PASS",
        "error_category": "NONE",
    }
    for field, expected in expected_values.items():
        if row[field] != expected:
            raise EvidenceError(f"{expected_case}: invalid {field}")
    inspector = json.loads((case_directory / "inspector.json").read_text(encoding="utf-8"))
    if (
        inspector.get("format") != "CCDB-AS-1.0"
        or inspector.get("fileVersion") != 5
        or inspector.get("manifestGeneration") != expected_generation
        or inspector.get("dataKeyEpoch") != expected_generation
        or inspector.get("nonceUseCount")
        != positive_integer(row["nonce_use_count"], expected_case)
        or inspector.get("nonceDuplicateCount") != 0
        or inspector.get("nonceUnique") is not True
        or inspector.get("completeAndVerified") is not True
    ):
        raise EvidenceError(f"{expected_case}: strict inspector report mismatch")

    validate_attestation(
        case_directory / "host-interruption-attestation.json", expected_case, boundary
    )
    if (case_directory / "maven-exit-status/recovery.txt").read_text().strip() != "0":
        raise EvidenceError(f"{expected_case}: recovery Maven exit is not zero")
    recovery_log = (case_directory / "recovery-maven.log").read_text(errors="replace")
    workload_log = (case_directory / "workload-maven.log").read_text(errors="replace")
    host_console = (case_directory / "host-console.log").read_text(errors="replace")
    if "BUILD SUCCESS" not in recovery_log or "CCDB_POWERLOSS_BOUNDARY_REACHED=" not in workload_log:
        raise EvidenceError(f"{expected_case}: incomplete Maven/workload logs")
    if boundary not in host_console or expected_case not in host_console:
        raise EvidenceError(f"{expected_case}: host console did not observe the reached boundary")
    xml_path = case_directory / "surefire-reports/TEST-M7PowerLossGuestHarnessTest.xml"
    validate_surefire(xml_path)
    txt = (case_directory / "surefire-reports/M7PowerLossGuestHarnessTest.txt").read_text(
        errors="replace"
    )
    if not re.search(r"Tests run:\s*1,\s*Failures:\s*0,\s*Errors:\s*0,\s*Skipped:\s*0", txt):
        raise EvidenceError(f"{expected_case}: Surefire TXT result mismatch")

    if require_manifest:
        manifest_path = case_directory / "case-manifest.json"
        if not manifest_path.is_file():
            raise EvidenceError(f"{expected_case}: missing case manifest")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if (
            manifest.get("schema") != CASE_SCHEMA
            or manifest.get("case_id") != expected_case
            or manifest.get("force_boundary") != boundary
            or manifest.get("source_identity") != source_identity
            or not isinstance(manifest.get("artifacts"), dict)
        ):
            raise EvidenceError(f"{expected_case}: case manifest identity mismatch")
        expected_artifacts = all_files - {"case-manifest.json"}
        if set(manifest["artifacts"]) != expected_artifacts:
            raise EvidenceError(f"{expected_case}: case manifest inventory mismatch")
        for relative, reference in manifest["artifacts"].items():
            if reference.get("path") != relative:
                raise EvidenceError(f"{expected_case}: manifest path mismatch")
            verify_ref(case_directory, reference, f"{expected_case} {relative}")
    return {"case_id": expected_case, "force_boundary": boundary, "source_identity": source_identity}


def build_case_manifest(case_directory: Path) -> None:
    identity = validate_case(case_directory, require_manifest=False)
    manifest_path = case_directory / "case-manifest.json"
    if manifest_path.exists():
        raise EvidenceError(f"refusing to overwrite {manifest_path}")
    artifacts: dict[str, Any] = {}
    for path in sorted(case_directory.rglob("*")):
        if path.is_symlink():
            raise EvidenceError(f"symlink is forbidden in case evidence: {path}")
        if path.is_file():
            relative = path.relative_to(case_directory).as_posix()
            artifacts[relative] = artifact_ref(case_directory, path)
    value = {"schema": CASE_SCHEMA, **identity, "artifacts": artifacts}
    manifest_path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def validate_case_set(evidence: Path) -> tuple[list[dict[str, str]], list[Path]]:
    cases_root = evidence / "cases"
    directories = sorted(path for path in cases_root.iterdir() if path.is_dir()) if cases_root.is_dir() else []
    results = [validate_case(path) for path in directories]
    found = [result["case_id"] for result in results]
    expected = [case_id(boundary) for boundary in BOUNDARIES]
    if len(found) != len(set(found)):
        raise EvidenceError("duplicate power-loss case id")
    if set(found) != set(expected):
        raise EvidenceError(
            f"power-loss case set mismatch: missing={sorted(set(expected) - set(found))}, "
            f"extra={sorted(set(found) - set(expected))}"
        )
    identities = {result["source_identity"] for result in results}
    if len(identities) != 1:
        raise EvidenceError("power-loss cases use different source identities")
    return results, directories


def seal_evidence(evidence: Path) -> None:
    if (evidence / "run-manifest.json").exists() or (evidence / "checksums.sha256").exists():
        raise EvidenceError("refusing to overwrite an already sealed evidence directory")
    results, directories = validate_case_set(evidence)
    source_identity = results[0]["source_identity"]
    cases = {
        result["case_id"]: artifact_ref(evidence, directory / "case-manifest.json")
        for result, directory in zip(results, directories)
    }
    manifest = {
        "schema": RUN_SCHEMA,
        "source_identity": source_identity,
        "case_count": len(results),
        "cases": cases,
    }
    (evidence / "run-manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    excluded = {"checksums.sha256", "M7_POWERLOSS_VALIDATION_SUMMARY.md"}
    lines = []
    for path in sorted(evidence.rglob("*")):
        if path.is_file() and path.relative_to(evidence).as_posix() not in excluded:
            relative = path.relative_to(evidence).as_posix()
            lines.append(f"{sha256_file(path)}  ./{relative}")
    (evidence / "checksums.sha256").write_text("\n".join(lines) + "\n", encoding="utf-8")


def validate_checksums(evidence: Path) -> int:
    path = evidence / "checksums.sha256"
    if not path.is_file():
        raise EvidenceError("missing checksums.sha256")
    listed: dict[str, str] = {}
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        match = re.fullmatch(r"([0-9a-f]{64})  \./(.+)", line)
        if match is None:
            raise EvidenceError(f"malformed checksum line {number}")
        digest, relative = match.groups()
        if relative in listed:
            raise EvidenceError(f"duplicate checksum path: {relative}")
        listed[relative] = digest
    excluded = {"checksums.sha256", "M7_POWERLOSS_VALIDATION_SUMMARY.md"}
    actual = {
        path.relative_to(evidence).as_posix()
        for path in evidence.rglob("*")
        if path.is_file() and path.relative_to(evidence).as_posix() not in excluded
    }
    if set(listed) != actual:
        raise EvidenceError(
            f"checksum inventory mismatch: missing={sorted(actual - set(listed))}, "
            f"extra={sorted(set(listed) - actual)}"
        )
    for relative, digest in listed.items():
        if sha256_file(safe_path(evidence, relative)) != digest:
            raise EvidenceError(f"checksum mismatch: {relative}")
    return len(listed)


def analyze(evidence: Path, output_md: Path | None) -> dict[str, Any]:
    manifest_path = evidence / "run-manifest.json"
    if not manifest_path.is_file():
        raise EvidenceError("missing run-manifest.json")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("schema") != RUN_SCHEMA or manifest.get("case_count") != len(BOUNDARIES):
        raise EvidenceError("run manifest schema or case count mismatch")
    results, directories = validate_case_set(evidence)
    if manifest.get("source_identity") != results[0]["source_identity"]:
        raise EvidenceError("run manifest source identity mismatch")
    expected_cases = {result["case_id"] for result in results}
    if set(manifest.get("cases", {})) != expected_cases:
        raise EvidenceError("run manifest case references mismatch")
    by_name = {path.name: path for path in directories}
    for name, reference in manifest["cases"].items():
        path = verify_ref(evidence, reference, f"run manifest case {name}")
        if path != (by_name[name] / "case-manifest.json").resolve():
            raise EvidenceError(f"run manifest points to the wrong case manifest: {name}")
    checksum_count = validate_checksums(evidence)
    result = {
        "cases": len(results),
        "failures": 0,
        "source_identity": results[0]["source_identity"],
        "checksums": checksum_count,
    }
    if output_md is not None:
        output_md.write_text(
            "# M7 OS/power-loss host validation\n\n"
            "Status: **HOST VALIDATION PASS**\n\n"
            f"- Independent cases: {len(results)}\n"
            f"- Source identity: `{results[0]['source_identity']}`\n"
            "- Recovery, query, v5 inspector and nonce audit: PASS for every case\n"
            "- Uncommitted rows visible: false for every case\n"
            "- Legacy downgrade attempted: false for every case\n"
            f"- Verified checksums: {checksum_count}\n",
            encoding="utf-8",
        )
    return result


def parser() -> argparse.ArgumentParser:
    value = argparse.ArgumentParser()
    subparsers = value.add_subparsers(dest="command", required=True)
    build = subparsers.add_parser("build-case-manifest")
    build.add_argument("--case-dir", required=True, type=Path)
    seal = subparsers.add_parser("seal")
    seal.add_argument("--evidence-dir", required=True, type=Path)
    check = subparsers.add_parser("analyze")
    check.add_argument("--evidence-dir", required=True, type=Path)
    check.add_argument("--output-md", type=Path)
    return value


def main() -> int:
    arguments = parser().parse_args()
    try:
        if arguments.command == "build-case-manifest":
            build_case_manifest(arguments.case_dir.resolve())
            print(f"M7 power-loss case manifest ready: {arguments.case_dir}")
        elif arguments.command == "seal":
            seal_evidence(arguments.evidence_dir.resolve())
            print(f"M7 power-loss evidence sealed: {arguments.evidence_dir}")
        else:
            result = analyze(
                arguments.evidence_dir.resolve(),
                arguments.output_md.resolve() if arguments.output_md else None,
            )
            print(json.dumps(result, sort_keys=True))
        return 0
    except (EvidenceError, M7.EvidenceError, OSError, ValueError, KeyError, json.JSONDecodeError) as error:
        print(f"M7 power-loss evidence rejected: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
