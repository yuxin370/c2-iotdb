#!/usr/bin/env python3
"""Collect and strictly validate offline M7 target-host evidence."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any


SOURCE_SCHEMA_V1 = "ccdb-m7-source-identity-v1"
SOURCE_SCHEMA_V2 = "ccdb-m7-source-identity-v2"
SOURCE_SCHEMA = SOURCE_SCHEMA_V2
SUPPORTED_SOURCE_SCHEMAS = {SOURCE_SCHEMA_V1, SOURCE_SCHEMA_V2}
EVIDENCE_OUTPUT_POLICY = "exclude_caller_output_if_inside_repository"
RUN_SCHEMA = "ccdb-m7-host-validation-v1"
EXPECTED_CYCLES = 1000
EXPECTED_FAILPOINTS = (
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
FAILPOINT_COLUMNS = (
    "failpoint",
    "expected_child_exit",
    "actual_child_exit",
    "reopened_generation",
    "key_epoch",
    "file_version",
    "row_digest",
    "nonce_count",
    "nonce_duplicate_count",
    "nonce_unique",
    "result_verified",
)
LIFECYCLE_COLUMNS = (
    "cycle",
    "seed",
    "rows",
    "manifest_generation",
    "key_epoch_count",
    "reservation_count",
    "nonce_unique",
    "page_ciphertext_preserved",
    "result_verified",
)
SOURCE_COMPONENTS = (
    "head_commit",
    "status_porcelain_v2",
    "staged_diff",
    "unstaged_diff",
    "files",
)
SHA256_PATTERN = re.compile(r"[0-9a-f]{64}")
EXCLUDED_DIRECTORY_NAMES = {"target", "artifacts", "logs", "__pycache__", "lifecycle-host"}


class EvidenceError(Exception):
    pass


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def canonical_json(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def run_git(repository: Path, *arguments: str) -> bytes:
    completed = subprocess.run(
        ["git", "-C", str(repository), *arguments],
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if completed.returncode != 0:
        message = completed.stderr.decode("utf-8", errors="replace").strip()
        raise EvidenceError(f"git {' '.join(arguments)} failed: {message}")
    return completed.stdout


def relative_output(repository: Path, output: Path | None) -> PurePosixPath | None:
    if output is None:
        return None
    try:
        return PurePosixPath(output.resolve().relative_to(repository.resolve()).as_posix())
    except ValueError:
        return None


def excluded_source_path(
    path: PurePosixPath, output_relatives: tuple[PurePosixPath, ...]
) -> bool:
    if any(path == output or output in path.parents for output in output_relatives):
        return True
    if any(part in EXCLUDED_DIRECTORY_NAMES for part in path.parts):
        return True
    if "benchmarks" in path.parts and "raw" in path.parts:
        return True
    if path.suffix.lower() in {".log", ".tsfile", ".class"}:
        return True
    return False


def source_status_pathspecs(output_relatives: tuple[PurePosixPath, ...]) -> list[str]:
    patterns = [
        ":(top,exclude,glob)**/target/**",
        ":(top,exclude,glob)**/artifacts/**",
        ":(top,exclude,glob)**/logs/**",
        ":(top,exclude,glob)**/__pycache__/**",
        ":(top,exclude,glob)lifecycle-host/**",
        ":(top,exclude,glob)benchmarks/**/raw/**",
        ":(top,exclude,glob)**/*.log",
        ":(top,exclude,glob)**/*.tsfile",
        ":(top,exclude,glob)**/*.class",
    ]
    patterns.extend(
        f":(top,exclude,literal){output_relative.as_posix()}"
        for output_relative in output_relatives
    )
    return patterns


def content_record(repository: Path, relative: PurePosixPath, category: str) -> dict[str, Any]:
    path = repository / relative
    if path.is_symlink():
        content = os.readlink(path).encode("utf-8")
        state = "symlink"
        length = len(content)
        digest = sha256_bytes(content)
    elif path.is_file():
        state = "file"
        length = path.stat().st_size
        digest = sha256_file(path)
    else:
        state = "deleted"
        length = 0
        digest = sha256_bytes(b"")
    return {
        "category": category,
        "path": relative.as_posix(),
        "state": state,
        "length": length,
        "sha256": digest,
    }


def changed_tracked_paths(
    repository: Path, output_relatives: tuple[PurePosixPath, ...]
) -> set[PurePosixPath]:
    encoded = run_git(
        repository,
        "diff",
        "--name-only",
        "-z",
        "HEAD",
        "--",
        ".",
        *source_status_pathspecs(output_relatives),
    )
    return {
        PurePosixPath(item.decode("utf-8", errors="surrogateescape"))
        for item in encoded.split(b"\0")
        if item
    }


def untracked_paths(
    repository: Path, output_relatives: tuple[PurePosixPath, ...]
) -> set[PurePosixPath]:
    encoded = run_git(
        repository,
        "ls-files",
        "--others",
        "--exclude-standard",
        "-z",
        "--",
        ".",
    )
    result = set()
    for item in encoded.split(b"\0"):
        if not item:
            continue
        relative = PurePosixPath(item.decode("utf-8", errors="surrogateescape"))
        if not excluded_source_path(relative, output_relatives):
            result.add(relative)
    return result


def files_csv_bytes(files: list[dict[str, Any]]) -> bytes:
    import io

    output = io.StringIO(newline="")
    writer = csv.DictWriter(
        output, fieldnames=("category", "path", "state", "length", "sha256"), lineterminator="\n"
    )
    writer.writeheader()
    writer.writerows(files)
    return output.getvalue().encode("utf-8")


def artifact_ref_from_bytes(path: str, value: bytes) -> dict[str, Any]:
    return {"path": path, "length": len(value), "sha256": sha256_bytes(value)}


def source_exclusions(
    schema: str, output_relative: PurePosixPath | None
) -> dict[str, Any]:
    exclusions: dict[str, Any] = {
        "directory_names": sorted(EXCLUDED_DIRECTORY_NAMES),
        "benchmark_raw_directories": True,
        "suffixes": [".class", ".log", ".tsfile"],
        "git_standard_excludes": True,
    }
    if schema == SOURCE_SCHEMA_V1:
        exclusions["evidence_output"] = (
            output_relative.as_posix() if output_relative is not None else None
        )
    elif schema == SOURCE_SCHEMA_V2:
        exclusions["evidence_output_policy"] = EVIDENCE_OUTPUT_POLICY
    else:
        raise EvidenceError(f"unsupported source manifest schema: {schema}")
    return exclusions


def source_identity_payload(manifest: dict[str, Any]) -> dict[str, Any]:
    schema = manifest.get("schema")
    if schema == SOURCE_SCHEMA_V1:
        payload = dict(manifest)
        payload.pop("identity_sha256", None)
        return payload
    if schema == SOURCE_SCHEMA_V2:
        required = ("schema", "head_commit", "components", "files", "exclusions")
        if any(name not in manifest for name in required):
            raise EvidenceError("source identity payload is incomplete")
        return {name: manifest[name] for name in required}
    raise EvidenceError("unsupported source manifest schema")


def source_identity_sha256(manifest: dict[str, Any]) -> str:
    return sha256_bytes(canonical_json(source_identity_payload(manifest)))


def collection_output_relative(manifest: dict[str, Any]) -> PurePosixPath | None:
    if manifest.get("schema") != SOURCE_SCHEMA_V2:
        return None
    metadata = manifest.get("collection_metadata")
    if not isinstance(metadata, dict) or set(metadata) != {"evidence_output"}:
        raise EvidenceError("source collection metadata mismatch")
    value = metadata["evidence_output"]
    if value is None:
        return None
    if not isinstance(value, str):
        raise EvidenceError("source collection evidence output is invalid")
    relative = PurePosixPath(value)
    if relative.is_absolute() or ".." in relative.parts or not relative.parts:
        raise EvidenceError("source collection evidence output is unsafe")
    return relative


def capture_source_snapshot(
    repository: Path,
    output_to_exclude: Path | None,
    *,
    schema: str = SOURCE_SCHEMA,
    additional_outputs_to_exclude: tuple[Path, ...] = (),
) -> tuple[dict[str, Any], dict[str, bytes]]:
    repository = repository.resolve()
    if not (repository / ".git").exists():
        raise EvidenceError(f"not a Git worktree: {repository}")
    output_relative = relative_output(repository, output_to_exclude)
    output_relatives = tuple(
        sorted(
            {
                relative
                for relative in (
                    output_relative,
                    *(relative_output(repository, path) for path in additional_outputs_to_exclude),
                )
                if relative is not None
            },
            key=lambda path: path.as_posix(),
        )
    )
    head_commit = run_git(repository, "rev-parse", "HEAD").decode("ascii").strip()
    if not re.fullmatch(r"[0-9a-f]{40,64}", head_commit):
        raise EvidenceError("invalid HEAD commit identity")

    source_pathspecs = [".", *source_status_pathspecs(output_relatives)]
    status_arguments = ["status", "--porcelain=v2", "--untracked-files=all", "--"]
    status_arguments.extend(source_pathspecs)
    components = {
        "head-commit.txt": (head_commit + "\n").encode("ascii"),
        "status-porcelain-v2.txt": run_git(repository, *status_arguments),
        "staged.patch": run_git(
            repository,
            "diff",
            "--cached",
            "--binary",
            "--no-ext-diff",
            "--",
            *source_pathspecs,
        ),
        "unstaged.patch": run_git(
            repository,
            "diff",
            "--binary",
            "--no-ext-diff",
            "--",
            *source_pathspecs,
        ),
    }
    files = [
        content_record(repository, path, "tracked_changed")
        for path in sorted(
            changed_tracked_paths(repository, output_relatives), key=lambda item: item.as_posix()
        )
    ]
    files.extend(
        content_record(repository, path, "untracked_build_input")
        for path in sorted(
            untracked_paths(repository, output_relatives), key=lambda item: item.as_posix()
        )
    )
    components["files.csv"] = files_csv_bytes(files)
    component_refs = {
        "head_commit": artifact_ref_from_bytes("head-commit.txt", components["head-commit.txt"]),
        "status_porcelain_v2": artifact_ref_from_bytes(
            "status-porcelain-v2.txt", components["status-porcelain-v2.txt"]
        ),
        "staged_diff": artifact_ref_from_bytes("staged.patch", components["staged.patch"]),
        "unstaged_diff": artifact_ref_from_bytes("unstaged.patch", components["unstaged.patch"]),
        "files": artifact_ref_from_bytes("files.csv", components["files.csv"]),
    }
    descriptor = {
        "schema": schema,
        "head_commit": head_commit,
        "components": component_refs,
        "files": files,
        "exclusions": source_exclusions(schema, output_relative),
    }
    if schema == SOURCE_SCHEMA_V2:
        descriptor["collection_metadata"] = {
            "evidence_output": output_relative.as_posix() if output_relative else None
        }
    descriptor["identity_sha256"] = source_identity_sha256(descriptor)
    return descriptor, components


def collect_source_identity(repository: Path, output: Path, exclude_output: Path | None) -> str:
    if output.exists() and any(output.iterdir()):
        raise EvidenceError(f"source identity directory is not empty: {output}")
    descriptor, components = capture_source_snapshot(repository, exclude_output)
    output.mkdir(parents=True, exist_ok=True)
    for name, value in components.items():
        (output / name).write_bytes(value)
    (output / "source-manifest.json").write_text(
        json.dumps(descriptor, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return str(descriptor["identity_sha256"])


def safe_artifact_path(root: Path, relative: str) -> Path:
    logical = PurePosixPath(relative)
    if logical.is_absolute() or ".." in logical.parts or not logical.parts:
        raise EvidenceError(f"unsafe artifact path: {relative}")
    path = (root / logical).resolve()
    try:
        path.relative_to(root.resolve())
    except ValueError as error:
        raise EvidenceError(f"artifact escapes evidence directory: {relative}") from error
    return path


def verify_artifact_ref(root: Path, reference: dict[str, Any], label: str) -> Path:
    if set(reference) != {"path", "length", "sha256"}:
        raise EvidenceError(f"{label}: malformed artifact reference")
    path = safe_artifact_path(root, str(reference["path"]))
    if not path.is_file():
        raise EvidenceError(f"{label}: missing {reference['path']}")
    if path.stat().st_size != int(reference["length"]):
        raise EvidenceError(f"{label}: length mismatch")
    digest = str(reference["sha256"]).lower()
    if not SHA256_PATTERN.fullmatch(digest) or sha256_file(path) != digest:
        raise EvidenceError(f"{label}: SHA-256 mismatch")
    return path


def artifact_ref(root: Path, path: Path) -> dict[str, Any]:
    resolved = path.resolve()
    try:
        relative = resolved.relative_to(root.resolve()).as_posix()
    except ValueError as error:
        raise EvidenceError(f"artifact outside evidence directory: {path}") from error
    if not resolved.is_file():
        raise EvidenceError(f"missing artifact: {relative}")
    return {
        "path": relative,
        "length": resolved.stat().st_size,
        "sha256": sha256_file(resolved),
    }


def load_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise EvidenceError(f"cannot parse JSON {path}: {error}") from error
    if not isinstance(value, dict):
        raise EvidenceError(f"JSON root is not an object: {path}")
    return value


def validate_source_manifest(path: Path) -> dict[str, Any]:
    manifest = load_json(path)
    schema = manifest.get("schema")
    if schema not in SUPPORTED_SOURCE_SCHEMAS:
        raise EvidenceError("unsupported source manifest schema")
    identity = str(manifest.get("identity_sha256", ""))
    if not SHA256_PATTERN.fullmatch(identity):
        raise EvidenceError("invalid source identity SHA-256")
    if source_identity_sha256(manifest) != identity:
        raise EvidenceError("source identity is not reproducible")
    if schema == SOURCE_SCHEMA_V2:
        expected_fields = {
            "schema",
            "head_commit",
            "components",
            "files",
            "exclusions",
            "collection_metadata",
            "identity_sha256",
        }
        if set(manifest) != expected_fields:
            raise EvidenceError("source manifest v2 field set mismatch")
        if manifest.get("exclusions") != source_exclusions(SOURCE_SCHEMA_V2, None):
            raise EvidenceError("source manifest v2 exclusion policy mismatch")
        collection_output_relative(manifest)
    components = manifest.get("components")
    if not isinstance(components, dict) or set(components) != set(SOURCE_COMPONENTS):
        raise EvidenceError("source component set mismatch")
    for name in SOURCE_COMPONENTS:
        verify_artifact_ref(path.parent, components[name], f"source component {name}")
    head_path = safe_artifact_path(path.parent, components["head_commit"]["path"])
    if head_path.read_text(encoding="ascii").strip() != manifest.get("head_commit"):
        raise EvidenceError("HEAD component does not match source manifest")
    files = manifest.get("files")
    if not isinstance(files, list):
        raise EvidenceError("source file inventory is missing")
    required_file_keys = {"category", "path", "state", "length", "sha256"}
    seen_paths = set()
    for item in files:
        if not isinstance(item, dict) or set(item) != required_file_keys:
            raise EvidenceError("malformed source file inventory row")
        relative = str(item["path"])
        if relative in seen_paths:
            raise EvidenceError(f"duplicate source path: {relative}")
        seen_paths.add(relative)
        if item["category"] not in {"tracked_changed", "untracked_build_input"}:
            raise EvidenceError(f"invalid source category: {relative}")
        if item["state"] not in {"file", "symlink", "deleted"}:
            raise EvidenceError(f"invalid source state: {relative}")
        if int(item["length"]) < 0 or not SHA256_PATTERN.fullmatch(str(item["sha256"])):
            raise EvidenceError(f"invalid source length or digest: {relative}")
    files_path = safe_artifact_path(path.parent, components["files"]["path"])
    with files_path.open(newline="", encoding="utf-8") as source:
        reader = csv.DictReader(source)
        if tuple(reader.fieldnames or ()) != (
            "category",
            "path",
            "state",
            "length",
            "sha256",
        ):
            raise EvidenceError("files.csv column contract mismatch")
        csv_rows = list(reader)
    normalized = [
        {
            "category": row["category"],
            "path": row["path"],
            "state": row["state"],
            "length": int(row["length"]),
            "sha256": row["sha256"],
        }
        for row in csv_rows
    ]
    if normalized != files:
        raise EvidenceError("files.csv does not match source manifest inventory")
    return manifest


def verify_current_source(
    repository: Path, manifest_path: Path, exclude_output: Path | None
) -> str:
    stored = validate_source_manifest(manifest_path)
    additional_outputs: tuple[Path, ...] = ()
    stored_output = collection_output_relative(stored)
    if stored_output is not None:
        additional_outputs = (repository.resolve() / stored_output,)
    current, _ = capture_source_snapshot(
        repository,
        exclude_output,
        schema=str(stored["schema"]),
        additional_outputs_to_exclude=additional_outputs,
    )
    if current["identity_sha256"] != stored["identity_sha256"]:
        raise EvidenceError(
            f"source identity changed: expected {stored['identity_sha256']}, "
            f"actual {current['identity_sha256']}"
        )
    return str(stored["identity_sha256"])


def read_exit_status(path: Path) -> int:
    try:
        return int(path.read_text(encoding="ascii").strip())
    except (OSError, ValueError) as error:
        raise EvidenceError(f"invalid Maven exit status: {path}") from error


def build_run_manifest(evidence: Path, cycles: int, seed: int) -> Path:
    evidence = evidence.resolve()
    source_manifest_path = evidence / "source-identity/source-manifest.json"
    source_manifest = validate_source_manifest(source_manifest_path)
    source_identity = str(source_manifest["identity_sha256"])

    def reference(relative: str) -> dict[str, Any]:
        return artifact_ref(evidence, evidence / relative)

    failpoint_exit = read_exit_status(evidence / "maven-exit-status/failpoint.txt")
    lifecycle_exit = read_exit_status(evidence / "maven-exit-status/lifecycle.txt")
    manifest = {
        "schema": RUN_SCHEMA,
        "created_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "configured_cycles": cycles,
        "seed": seed,
        "source_identity": {
            "identity_sha256": source_identity,
            "identity_file": reference("source-identity.txt"),
            "manifest": reference("source-identity/source-manifest.json"),
        },
        "identity_checks": {
            "before_failpoint": reference("source-identity-before-failpoint.txt"),
            "before_lifecycle": reference("source-identity-before-lifecycle.txt"),
            "after_lifecycle": reference("source-identity-after-lifecycle.txt"),
        },
        "runs": {
            "failpoint": {
                "maven_exit_status": failpoint_exit,
                "source_identity_sha256": source_identity,
                "artifacts": {
                    "log": reference("failpoint-maven.log"),
                    "xml": reference(
                        "surefire-reports/failpoint/"
                        "TEST-org.apache.tsfile.write.writer.AuthenticatedLifecycleFailpointTest.xml"
                    ),
                    "txt": reference(
                        "surefire-reports/failpoint/"
                        "org.apache.tsfile.write.writer.AuthenticatedLifecycleFailpointTest.txt"
                    ),
                    "csv": reference("failpoints.csv"),
                    "exit_status": reference("maven-exit-status/failpoint.txt"),
                },
            },
            "lifecycle": {
                "maven_exit_status": lifecycle_exit,
                "source_identity_sha256": source_identity,
                "artifacts": {
                    "log": reference("lifecycle-maven.log"),
                    "xml": reference(
                        "surefire-reports/lifecycle/"
                        "TEST-org.apache.tsfile.write.AuthenticatedTsFileReadWriteTest.xml"
                    ),
                    "txt": reference(
                        "surefire-reports/lifecycle/"
                        "org.apache.tsfile.write.AuthenticatedTsFileReadWriteTest.txt"
                    ),
                    "csv": reference("lifecycle.csv"),
                    "exit_status": reference("maven-exit-status/lifecycle.txt"),
                },
            },
        },
        "commands_log": reference("commands.log"),
        "environment": {
            name: reference(name)
            for name in (
                "java-version.txt",
                "maven-version.txt",
                "uname.txt",
                "lscpu.txt",
                "memory.txt",
                "filesystem.txt",
                "mounts.txt",
            )
        },
    }
    output = evidence / "run-manifest.json"
    output.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return output


def parse_boolean(value: str, label: str) -> bool:
    if value not in {"true", "false"}:
        raise EvidenceError(f"{label}: invalid boolean {value!r}")
    return value == "true"


def expected_row_digest(rows: int) -> str:
    digest = hashlib.sha256()
    for position in range(rows):
        digest.update(struct.pack(">q", position))
        digest.update(struct.pack(">i", position * 3))
    return digest.hexdigest()


def validate_failpoints(path: Path) -> list[dict[str, Any]]:
    with path.open(newline="", encoding="utf-8") as source:
        raw_rows = list(csv.reader(source))
    if len(raw_rows) != len(EXPECTED_FAILPOINTS):
        raise EvidenceError(f"failpoints.csv must contain exactly 12 rows, found {len(raw_rows)}")
    rows = []
    for row_number, raw in enumerate(raw_rows, 1):
        if len(raw) != len(FAILPOINT_COLUMNS) or any(value == "" for value in raw):
            raise EvidenceError(f"failpoints.csv row {row_number} is incomplete")
        values = dict(zip(FAILPOINT_COLUMNS, raw))
        try:
            parsed = {
                "failpoint": values["failpoint"],
                "expected_child_exit": int(values["expected_child_exit"]),
                "actual_child_exit": int(values["actual_child_exit"]),
                "reopened_generation": int(values["reopened_generation"]),
                "key_epoch": int(values["key_epoch"]),
                "file_version": int(values["file_version"]),
                "row_digest": values["row_digest"],
                "nonce_count": int(values["nonce_count"]),
                "nonce_duplicate_count": int(values["nonce_duplicate_count"]),
                "nonce_unique": parse_boolean(values["nonce_unique"], "nonce_unique"),
                "result_verified": parse_boolean(values["result_verified"], "result_verified"),
            }
        except ValueError as error:
            raise EvidenceError(f"failpoints.csv row {row_number} has an invalid integer") from error
        rows.append(parsed)
    names = [row["failpoint"] for row in rows]
    if len(set(names)) != len(names) or set(names) != set(EXPECTED_FAILPOINTS):
        raise EvidenceError("failpoint names are missing, duplicated or unknown")
    for row in rows:
        name = row["failpoint"]
        replacement = name == "AFTER_ATOMIC_REPLACEMENT"
        if row["expected_child_exit"] != row["actual_child_exit"]:
            raise EvidenceError(f"{name}: expected/actual child exits differ")
        if not 1 <= row["expected_child_exit"] <= 125:
            raise EvidenceError(f"{name}: child exit is outside the stable range")
        if row["reopened_generation"] != (2 if replacement else 1):
            raise EvidenceError(f"{name}: reopened generation is unexpected")
        if row["key_epoch"] != (2 if replacement else 1):
            raise EvidenceError(f"{name}: reopened key epoch is unexpected")
        if row["file_version"] != 5:
            raise EvidenceError(f"{name}: reopened result is not v5")
        if row["row_digest"] != expected_row_digest(30 if replacement else 20):
            raise EvidenceError(f"{name}: logical row digest mismatch")
        if row["nonce_count"] <= 0 or row["nonce_duplicate_count"] != 0:
            raise EvidenceError(f"{name}: nonce counts are invalid")
        if not row["nonce_unique"] or not row["result_verified"]:
            raise EvidenceError(f"{name}: reopen verification did not pass")
    return rows


def strictly_increasing(values: list[int], label: str) -> None:
    if any(current >= following for current, following in zip(values, values[1:])):
        raise EvidenceError(f"{label} is not strictly increasing")


def validate_lifecycle(path: Path, seed: int) -> list[dict[str, str]]:
    with path.open(newline="", encoding="utf-8") as source:
        reader = csv.DictReader(source)
        if tuple(reader.fieldnames or ()) != LIFECYCLE_COLUMNS:
            raise EvidenceError("lifecycle.csv column contract mismatch")
        rows = list(reader)
    if len(rows) != EXPECTED_CYCLES:
        raise EvidenceError(f"lifecycle.csv must contain exactly 1000 rows, found {len(rows)}")
    for cycle, row in enumerate(rows):
        if set(row) != set(LIFECYCLE_COLUMNS) or any(
            value is None or value == "" for value in row.values()
        ):
            raise EvidenceError(f"lifecycle.csv row {cycle + 2} is incomplete or has extra fields")
    try:
        cycles = [int(row["cycle"]) for row in rows]
        seeds = [int(row["seed"]) for row in rows]
        generations = [int(row["manifest_generation"]) for row in rows]
        key_epochs = [int(row["key_epoch_count"]) for row in rows]
        reservations = [int(row["reservation_count"]) for row in rows]
        row_counts = [int(row["rows"]) for row in rows]
    except ValueError as error:
        raise EvidenceError("lifecycle.csv contains an invalid integer") from error
    if cycles != list(range(EXPECTED_CYCLES)):
        raise EvidenceError("lifecycle cycles are duplicated, missing or out of order")
    if set(seeds) != {seed}:
        raise EvidenceError("lifecycle seed does not match run manifest")
    strictly_increasing(generations, "manifest generation")
    strictly_increasing(key_epochs, "key epoch")
    strictly_increasing(reservations, "reservation count")
    strictly_increasing(row_counts, "logical row count")
    for cycle, row in enumerate(rows):
        for field in ("nonce_unique", "page_ciphertext_preserved", "result_verified"):
            if not parse_boolean(row[field], f"cycle {cycle} {field}"):
                raise EvidenceError(f"cycle {cycle}: {field} is not true")
    return rows


def validate_surefire_xml(
    path: Path, expected_test_property: str
) -> tuple[str, dict[str | None, str | None]]:
    try:
        suite = ET.parse(path).getroot()
    except (OSError, ET.ParseError) as error:
        raise EvidenceError(f"cannot parse Surefire XML {path}: {error}") from error
    for attribute, expected in (("tests", 1), ("failures", 0), ("errors", 0), ("skipped", 0)):
        if int(suite.attrib.get(attribute, "-1")) != expected:
            raise EvidenceError(f"{path.name}: unexpected Surefire {attribute}")
    properties = {
        item.attrib.get("name"): item.attrib.get("value") for item in suite.findall("./properties/property")
    }
    if properties.get("test") != expected_test_property:
        raise EvidenceError(f"{path.name}: selected test property mismatch")
    output = "\n".join(item.text or "" for item in suite.findall(".//system-out"))
    return output, properties


def validate_log_and_txt(log: Path, txt: Path, class_name: str) -> None:
    log_text = log.read_text(encoding="utf-8", errors="replace")
    txt_text = txt.read_text(encoding="utf-8", errors="replace")
    summary = "Tests run: 1, Failures: 0, Errors: 0, Skipped: 0"
    if "BUILD SUCCESS" not in log_text or summary not in log_text or class_name not in log_text:
        raise EvidenceError(f"{log.name}: incomplete successful Maven transcript")
    if summary not in txt_text or class_name not in txt_text:
        raise EvidenceError(f"{txt.name}: unexpected Surefire text report")


def require_mapping(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise EvidenceError(f"{label} is not an object")
    return value


def validate_run(evidence: Path, output_md: Path | None) -> dict[str, Any]:
    manifest_path = evidence / "run-manifest.json"
    manifest = load_json(manifest_path)
    if manifest.get("schema") != RUN_SCHEMA:
        raise EvidenceError("unsupported run manifest schema")
    if int(manifest.get("configured_cycles", -1)) != EXPECTED_CYCLES:
        raise EvidenceError("run manifest is not configured for exactly 1000 cycles")
    seed = int(manifest.get("seed", -1))

    source_identity = require_mapping(manifest.get("source_identity"), "source_identity")
    if set(source_identity) != {"identity_sha256", "identity_file", "manifest"}:
        raise EvidenceError("source identity reference set mismatch")
    identity = str(source_identity.get("identity_sha256", ""))
    if not SHA256_PATTERN.fullmatch(identity):
        raise EvidenceError("run manifest has an invalid source identity")
    identity_path = verify_artifact_ref(
        evidence,
        require_mapping(source_identity.get("identity_file"), "source identity file ref"),
        "source identity file",
    )
    if identity_path.read_text(encoding="ascii").strip() != identity:
        raise EvidenceError("source identity file does not match run manifest")
    source_manifest_path = verify_artifact_ref(
        evidence, require_mapping(source_identity.get("manifest"), "source manifest ref"), "source manifest"
    )
    source_manifest = validate_source_manifest(source_manifest_path)
    if source_manifest["identity_sha256"] != identity:
        raise EvidenceError("run/source manifest identity mismatch")

    identity_checks = require_mapping(manifest.get("identity_checks"), "identity_checks")
    if set(identity_checks) != {"before_failpoint", "before_lifecycle", "after_lifecycle"}:
        raise EvidenceError("source identity check set mismatch")
    for name, reference in identity_checks.items():
        check_path = verify_artifact_ref(evidence, reference, f"identity check {name}")
        if check_path.read_text(encoding="ascii").strip() != identity:
            raise EvidenceError(f"identity check {name} does not match")

    commands_log = verify_artifact_ref(
        evidence, require_mapping(manifest.get("commands_log"), "commands_log"), "commands log"
    )
    if commands_log.stat().st_size == 0:
        raise EvidenceError("commands.log is empty")
    environment = require_mapping(manifest.get("environment"), "environment")
    expected_environment = {
        "java-version.txt",
        "maven-version.txt",
        "uname.txt",
        "lscpu.txt",
        "memory.txt",
        "filesystem.txt",
        "mounts.txt",
    }
    if set(environment) != expected_environment:
        raise EvidenceError("environment artifact set mismatch")
    for name, reference in environment.items():
        path = verify_artifact_ref(evidence, reference, f"environment {name}")
        if path.stat().st_size == 0:
            raise EvidenceError(f"environment artifact is empty: {name}")

    runs = require_mapping(manifest.get("runs"), "runs")
    if set(runs) != {"failpoint", "lifecycle"}:
        raise EvidenceError("run set mismatch")
    resolved: dict[str, dict[str, Path]] = {}
    for run_name, run_value in runs.items():
        run = require_mapping(run_value, f"run {run_name}")
        if int(run.get("maven_exit_status", -1)) != 0:
            raise EvidenceError(f"{run_name} Maven exit status is not zero")
        if run.get("source_identity_sha256") != identity:
            raise EvidenceError(f"{run_name} source identity differs")
        artifacts = require_mapping(run.get("artifacts"), f"{run_name} artifacts")
        if set(artifacts) != {"log", "xml", "txt", "csv", "exit_status"}:
            raise EvidenceError(f"{run_name} artifact set mismatch")
        resolved[run_name] = {
            name: verify_artifact_ref(evidence, reference, f"{run_name} {name}")
            for name, reference in artifacts.items()
        }
        if read_exit_status(resolved[run_name]["exit_status"]) != 0:
            raise EvidenceError(f"{run_name} exit-status artifact is not zero")

    failpoint_rows = validate_failpoints(resolved["failpoint"]["csv"])
    lifecycle_rows = validate_lifecycle(resolved["lifecycle"]["csv"], seed)
    failpoint_output, failpoint_properties = validate_surefire_xml(
        resolved["failpoint"]["xml"], "AuthenticatedLifecycleFailpointTest"
    )
    lifecycle_test = (
        "AuthenticatedTsFileReadWriteTest#"
        "testRepeatedAppendAndRewrapPreservesNonceUniqueness"
    )
    _, lifecycle_properties = validate_surefire_xml(
        resolved["lifecycle"]["xml"], lifecycle_test
    )
    failpoint_output_property = Path(
        str(failpoint_properties.get("confidential.lifecycle.failpoints.output", ""))
    ).resolve()
    if failpoint_output_property != resolved["failpoint"]["csv"].resolve():
        raise EvidenceError("failpoint Surefire XML is not bound to failpoints.csv")
    if lifecycle_properties.get("confidential.lifecycle.stress.cycles") != str(EXPECTED_CYCLES):
        raise EvidenceError("lifecycle Surefire XML cycle configuration mismatch")
    if lifecycle_properties.get("confidential.lifecycle.stress.seed") != str(seed):
        raise EvidenceError("lifecycle Surefire XML seed mismatch")
    lifecycle_output_property = Path(
        str(lifecycle_properties.get("confidential.lifecycle.stress.output", ""))
    ).resolve()
    if lifecycle_output_property != resolved["lifecycle"]["csv"].resolve():
        raise EvidenceError("lifecycle Surefire XML is not bound to lifecycle.csv")
    validate_log_and_txt(
        resolved["failpoint"]["log"],
        resolved["failpoint"]["txt"],
        "AuthenticatedLifecycleFailpointTest",
    )
    validate_log_and_txt(
        resolved["lifecycle"]["log"],
        resolved["lifecycle"]["txt"],
        "AuthenticatedTsFileReadWriteTest",
    )
    emitted_rows = [line for line in failpoint_output.splitlines() if line.count(",") == 10]
    csv_lines = resolved["failpoint"]["csv"].read_text(encoding="utf-8").splitlines()
    if emitted_rows != csv_lines:
        raise EvidenceError("Surefire XML structured failpoint output differs from failpoints.csv")

    result = {
        "source_identity_sha256": identity,
        "failpoints": len(failpoint_rows),
        "lifecycle_cycles": len(lifecycle_rows),
        "seed": seed,
    }
    if output_md is not None:
        output_md.parent.mkdir(parents=True, exist_ok=True)
        output_md.write_text(
            "\n".join(
                (
                    "# M7 host validation analysis",
                    "",
                    "Overall: **PASS**",
                    "",
                    f"- Source identity: `{identity}`",
                    f"- Failpoints: {len(failpoint_rows)}",
                    f"- Lifecycle cycles: {len(lifecycle_rows)}",
                    f"- Seed: {seed}",
                    "- Maven exits: failpoint=0, lifecycle=0",
                    "",
                    "This result does not establish OS/power-loss validation or an M8/G4 gate.",
                    "",
                )
            ),
            encoding="utf-8",
        )
    return result


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="command", required=True)

    collect = subparsers.add_parser("collect-source")
    collect.add_argument("--repository-root", required=True, type=Path)
    collect.add_argument("--output", required=True, type=Path)
    collect.add_argument("--exclude-output-dir", type=Path)

    verify = subparsers.add_parser("verify-source")
    verify.add_argument("--repository-root", required=True, type=Path)
    verify.add_argument("--manifest", required=True, type=Path)
    verify.add_argument("--exclude-output-dir", type=Path)

    build = subparsers.add_parser("build-run-manifest")
    build.add_argument("--evidence-dir", required=True, type=Path)
    build.add_argument("--cycles", required=True, type=int)
    build.add_argument("--seed", required=True, type=int)

    analyze = subparsers.add_parser("analyze")
    analyze.add_argument("--evidence-dir", required=True, type=Path)
    analyze.add_argument("--output-md", type=Path)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    try:
        if args.command == "collect-source":
            identity = collect_source_identity(
                args.repository_root, args.output, args.exclude_output_dir
            )
            print(identity)
        elif args.command == "verify-source":
            identity = verify_current_source(
                args.repository_root, args.manifest, args.exclude_output_dir
            )
            print(identity)
        elif args.command == "build-run-manifest":
            path = build_run_manifest(args.evidence_dir, args.cycles, args.seed)
            print(path)
        elif args.command == "analyze":
            result = validate_run(args.evidence_dir.resolve(), args.output_md)
            print(
                "M7 host evidence accepted: "
                f"{result['failpoints']} failpoints, {result['lifecycle_cycles']} cycles"
            )
        else:
            raise EvidenceError(f"unsupported command: {args.command}")
    except (EvidenceError, OSError, ValueError, KeyError) as error:
        print(f"M7 host evidence rejected: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
