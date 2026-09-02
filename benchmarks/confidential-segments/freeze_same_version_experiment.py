#!/usr/bin/env python3

"""Freeze and verify the causal identity of the same-version experiment.

The file deliberately contains hashes and non-secret security mode declarations only. It never
reads or serializes the authenticated TsFile master key.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
from pathlib import Path
from typing import Any


SCRIPT_DIR = Path(__file__).resolve().parent
REPOSITORY = SCRIPT_DIR.parents[1]
SOURCE_DISTRIBUTION = (
    REPOSITORY
    / "iotdb/distribution/target/apache-iotdb-2.0.11-SNAPSHOT-all-bin"
    / "apache-iotdb-2.0.11-SNAPSHOT-all-bin"
)
BINARY_SUBTREES = ("lib", "sbin", "tools")
DEPLOYED_JAR_SOURCES = {
    "lib/calc-commons-2.0.11-SNAPSHOT.jar": (
        REPOSITORY
        / "iotdb/iotdb-core/calc-commons/target/calc-commons-2.0.11-SNAPSHOT.jar"
    ),
    "lib/iotdb-server-2.0.11-SNAPSHOT.jar": (
        REPOSITORY
        / "iotdb/iotdb-core/datanode/target/iotdb-server-2.0.11-SNAPSHOT.jar"
    ),
    "lib/tsfile-2.3.2-SNAPSHOT.jar": (
        REPOSITORY / "tsfile/java/tsfile/target/tsfile-2.3.2-SNAPSHOT.jar"
    ),
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        while chunk := source.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def canonical_hash(document: Any) -> str:
    payload = json.dumps(
        document, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return sha256_bytes(payload)


def tree_hash(
    root: Path,
    subtrees: tuple[str, ...],
    overrides: dict[str, Path] | None = None,
) -> tuple[str, int, int]:
    digest = hashlib.sha256()
    file_count = 0
    byte_count = 0
    effective_overrides = overrides or {}
    for subtree in subtrees:
        subtree_root = root / subtree
        if not subtree_root.is_dir():
            raise FileNotFoundError(f"Missing binary subtree: {subtree_root}")
        for path in sorted(item for item in subtree_root.rglob("*") if item.is_file()):
            relative_text = path.relative_to(root).as_posix()
            effective_path = effective_overrides.get(relative_text, path)
            if not effective_path.is_file():
                raise FileNotFoundError(effective_path)
            relative = relative_text.encode("utf-8")
            content_digest = bytes.fromhex(sha256_file(effective_path))
            digest.update(len(relative).to_bytes(4, "big"))
            digest.update(relative)
            digest.update(effective_path.stat().st_size.to_bytes(8, "big"))
            digest.update(content_digest)
            file_count += 1
            byte_count += effective_path.stat().st_size
    return digest.hexdigest(), file_count, byte_count


def run(command: list[str], *, cwd: Path = REPOSITORY) -> bytes:
    return subprocess.run(command, cwd=cwd, check=True, capture_output=True).stdout


def java_version() -> str:
    result = subprocess.run(
        ["java", "-version"], check=True, capture_output=True, text=True
    )
    return (result.stderr or result.stdout).strip()


def memory_size(path: Path) -> str:
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith("MEMORY_SIZE="):
            return line.split("=", 1)[1]
    raise ValueError(f"MEMORY_SIZE is absent from {path}")


def git_identity() -> dict[str, Any]:
    commit = run(["git", "rev-parse", "HEAD"]).decode().strip()
    status = run(["git", "status", "--porcelain=v1", "-z"])
    tracked_diff = run(["git", "diff", "--binary", "HEAD"])
    return {
        "commit": commit,
        "dirty": bool(status),
        "status_sha256": sha256_bytes(status),
        "tracked_diff_sha256": sha256_bytes(tracked_diff),
        "reproducibility_status": (
            "COMMIT_EXACT" if not status else "DIRTY_WORKTREE_REQUIRES_SOURCE_SNAPSHOT"
        ),
    }


def load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def build_identity(config_path: Path) -> dict[str, Any]:
    config = load_json(config_path)
    query_catalog = Path(config["query_catalog"])
    dataset_manifest = Path(config["dataset_manifest"])
    for required in (query_catalog, dataset_manifest, SOURCE_DISTRIBUTION):
        if not required.exists():
            raise FileNotFoundError(required)

    source_hash, source_files, source_bytes = tree_hash(
        SOURCE_DISTRIBUTION, BINARY_SUBTREES, DEPLOYED_JAR_SOURCES
    )
    variants: list[dict[str, Any]] = []
    mismatches: list[str] = []
    for variant in config["variants"]:
        runtime = Path(variant["runtime_root"])
        runtime_hash, runtime_files, runtime_bytes = tree_hash(runtime, BINARY_SUBTREES)
        same_binary = (
            runtime_hash == source_hash
            and runtime_files == source_files
            and runtime_bytes == source_bytes
        )
        if not same_binary:
            mismatches.append(variant["id"])
        variants.append(
            {
                "id": variant["id"],
                "layout": variant["layout"],
                "runtime_root": str(runtime),
                "dataset_root": variant["dataset_root"],
                "binary_sha256": runtime_hash,
                "binary_file_count": runtime_files,
                "binary_bytes": runtime_bytes,
                "same_as_source_distribution": same_binary,
                "datanode_memory_size": memory_size(runtime / "conf/datanode-env.sh"),
                "confignode_memory_size": memory_size(runtime / "conf/confignode-env.sh"),
                "iotdb_system_properties_sha256": sha256_file(
                    runtime / "conf/iotdb-system.properties"
                ),
                "security": variant["security"],
            }
        )

    security_contract = [
        {
            "id": variant["id"],
            "layout": variant["layout"],
            "security": variant["security"],
        }
        for variant in config["variants"]
    ]
    benchmark_artifacts = [
        SCRIPT_DIR
        / "persistent-jdbc/src/org/apache/iotdb/benchmark/confidential/PersistentJdbcBenchmark.java",
        SCRIPT_DIR / "run_persistent_jdbc_benchmark.sh",
        SCRIPT_DIR / "freeze_same_version_experiment.py",
    ]
    result: dict[str, Any] = {
        "schema_version": "CCDB-SAME-VERSION-IDENTITY-1",
        "status": "PASS" if not mismatches else "FAIL",
        "git": git_identity(),
        "iotdb_version": config["iotdb_version"],
        "java_version": java_version(),
        "client_jvm_options": config["measurement"]["client_jvm_options"],
        "dataset_manifest": str(dataset_manifest),
        "dataset_manifest_sha256": sha256_file(dataset_manifest),
        "query_catalog": str(query_catalog),
        "query_catalog_sha256": sha256_file(query_catalog),
        "security_configuration_sha256": canonical_hash(security_contract),
        "variant_config": str(config_path),
        "variant_config_sha256": sha256_file(config_path),
        "benchmark_artifacts": {
            str(path): sha256_file(path) for path in benchmark_artifacts
        },
        "source_distribution": str(SOURCE_DISTRIBUTION),
        "source_binary_sha256": source_hash,
        "source_binary_file_count": source_files,
        "source_binary_bytes": source_bytes,
        "binary_source_overrides": {
            relative: {
                "path": str(path),
                "sha256": sha256_file(path),
                "bytes": path.stat().st_size,
            }
            for relative, path in sorted(DEPLOYED_JAR_SOURCES.items())
        },
        "binary_subtrees": list(BINARY_SUBTREES),
        "same_binary_contract": not mismatches,
        "binary_mismatch_variants": mismatches,
        "variants": variants,
        "key_material_included": False,
    }
    return result


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--config",
        type=Path,
        default=SCRIPT_DIR / "same_version_variants.json",
    )
    parser.add_argument("--output", type=Path, required=True)
    arguments = parser.parse_args()

    identity = build_identity(arguments.config.resolve())
    arguments.output.parent.mkdir(parents=True, exist_ok=True)
    if arguments.output.exists():
        raise FileExistsError(f"Refusing to overwrite existing identity: {arguments.output}")
    arguments.output.write_text(
        json.dumps(identity, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    if identity["status"] != "PASS":
        raise SystemExit(
            "Same-binary identity FAIL: "
            + ", ".join(identity["binary_mismatch_variants"])
        )
    print(
        "SAME_VERSION_IDENTITY_PASS "
        f"binary={identity['source_binary_sha256']} output={arguments.output}"
    )


if __name__ == "__main__":
    main()
