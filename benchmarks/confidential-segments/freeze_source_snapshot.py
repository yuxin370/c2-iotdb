#!/usr/bin/env python3
#
# Licensed to the Apache Software Foundation (ASF) under one or more
# contributor license agreements. See the NOTICE file distributed with
# this work for additional information regarding copyright ownership.
# The ASF licenses this file to You under the Apache License, Version 2.0
# (the "License"); you may not use this file except in compliance with
# the License. You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Create a deterministic, secret-free source snapshot for a dirty worktree."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import stat
import subprocess
import tarfile
from pathlib import Path, PurePosixPath
from typing import Iterable


REPOSITORY = Path(__file__).resolve().parents[2]
SOURCE_SUFFIXES = {
    ".c",
    ".cc",
    ".conf",
    ".cpp",
    ".css",
    ".csv",
    ".fmpp",
    ".ftl",
    ".h",
    ".hpp",
    ".html",
    ".java",
    ".js",
    ".json",
    ".md",
    ".properties",
    ".proto",
    ".py",
    ".sh",
    ".sql",
    ".thrift",
    ".toml",
    ".ts",
    ".txt",
    ".xml",
    ".yaml",
    ".yml",
}
SOURCE_NAMES = {"Dockerfile", "Makefile", "NOTICE", "LICENSE", "mvnw", "pom.xml"}
EXCLUDED_PARTS = {
    "__pycache__",
    ".idea",
    ".vscode",
    "target",
    "build",
    "logs",
}
EXCLUDED_PREFIXES = (
    PurePosixPath("benchmarks/confidential-segments/artifacts"),
)
SECRET_SUFFIXES = {".hex", ".jks", ".key", ".keystore", ".p12", ".pem"}
SECRET_PARTS = {"credentials", "secrets"}


def run(command: list[str]) -> bytes:
    return subprocess.run(
        command, cwd=REPOSITORY, check=True, capture_output=True
    ).stdout


def git_paths(*arguments: str) -> list[PurePosixPath]:
    raw = run(["git", *arguments, "-z"])
    return [PurePosixPath(item.decode("utf-8")) for item in raw.split(b"\0") if item]


def gitlinks() -> dict[PurePosixPath, str]:
    links: dict[PurePosixPath, str] = {}
    for line in run(["git", "ls-files", "--stage"]).decode("utf-8").splitlines():
        metadata, path = line.split("\t", 1)
        mode, object_id, _ = metadata.split()
        if mode == "160000":
            links[PurePosixPath(path)] = object_id
    return links


def exclusion_reason(path: PurePosixPath, *, tracked: bool) -> str | None:
    if any(part in EXCLUDED_PARTS for part in path.parts):
        return "generated_or_runtime_directory"
    if any(path == prefix or prefix in path.parents for prefix in EXCLUDED_PREFIXES):
        return "historical_experiment_artifact"
    if any(part.lower() in SECRET_PARTS for part in path.parts):
        return "secret_directory"
    if path.suffix.lower() in SECRET_SUFFIXES:
        return "secret_key_suffix"
    if tracked:
        return None
    if path.name in SOURCE_NAMES or path.suffix.lower() in SOURCE_SUFFIXES:
        return None
    return "untracked_non_source"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        while chunk := source.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def add_deterministic_file(
    archive: tarfile.TarFile, relative: PurePosixPath, source: Path
) -> None:
    info = archive.gettarinfo(str(source), arcname=relative.as_posix())
    info.uid = 0
    info.gid = 0
    info.uname = ""
    info.gname = ""
    info.mtime = 0
    if source.is_symlink():
        archive.addfile(info)
        return
    with source.open("rb") as stream:
        archive.addfile(info, stream)


def write_archive(path: Path, files: Iterable[PurePosixPath]) -> None:
    with path.open("wb") as raw:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as compressed:
            with tarfile.open(fileobj=compressed, mode="w", format=tarfile.PAX_FORMAT) as archive:
                for relative in files:
                    add_deterministic_file(archive, relative, REPOSITORY / relative)


def file_record(
    path: PurePosixPath, category: str, gitlink_object_id: str | None = None
) -> dict[str, object]:
    if gitlink_object_id is not None:
        return {
            "path": path.as_posix(),
            "category": "gitlink",
            "gitlink_object_id": gitlink_object_id,
        }
    source = REPOSITORY / path
    mode = stat.S_IMODE(source.lstat().st_mode)
    return {
        "path": path.as_posix(),
        "category": category,
        "size": source.lstat().st_size,
        "mode": format(mode, "04o"),
        "sha256": sha256_file(source) if not source.is_symlink() else None,
        "symlink_target": os.readlink(source) if source.is_symlink() else None,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output-dir", type=Path, required=True)
    arguments = parser.parse_args()
    output = arguments.output_dir.resolve()
    if output.exists() and any(output.iterdir()):
        raise FileExistsError(f"Refusing to overwrite non-empty snapshot: {output}")
    output.mkdir(parents=True, exist_ok=True)

    tracked = git_paths("ls-files")
    untracked = git_paths("ls-files", "--others", "--exclude-standard")
    gitlink_objects = gitlinks()
    included: list[tuple[PurePosixPath, str]] = []
    excluded: list[dict[str, str]] = []
    for category, paths in (("tracked", tracked), ("untracked", untracked)):
        for path in paths:
            reason = exclusion_reason(path, tracked=category == "tracked")
            source = REPOSITORY / path
            if reason is not None:
                excluded.append({"path": path.as_posix(), "reason": reason})
            elif not source.exists() and not source.is_symlink():
                excluded.append({"path": path.as_posix(), "reason": "missing_worktree_path"})
            else:
                included.append((path, category))
    included.sort(key=lambda item: item[0].as_posix())
    excluded.sort(key=lambda item: item["path"])

    records = [
        file_record(path, category, gitlink_objects.get(path))
        for path, category in included
    ]
    manifest_path = output / "source-files.json"
    manifest_path.write_text(
        json.dumps(records, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )

    patch_path = output / "tracked-working-tree.patch"
    patch_path.write_bytes(run(["git", "diff", "--binary", "HEAD"]))
    archive_path = output / "source-tree.tar.gz"
    write_archive(
        archive_path,
        [path for path, _ in included if path not in gitlink_objects],
    )

    summary = {
        "schema_version": "CCDB-SOURCE-SNAPSHOT-1",
        "git_commit": run(["git", "rev-parse", "HEAD"]).decode().strip(),
        "git_status_sha256": hashlib.sha256(
            run(["git", "status", "--porcelain=v1", "-z"])
        ).hexdigest(),
        "tracked_patch": patch_path.name,
        "tracked_patch_sha256": sha256_file(patch_path),
        "source_archive": archive_path.name,
        "source_archive_sha256": sha256_file(archive_path),
        "source_manifest": manifest_path.name,
        "source_manifest_sha256": sha256_file(manifest_path),
        "included_file_count": len(included),
        "tracked_file_count": sum(category == "tracked" for _, category in included),
        "untracked_source_file_count": sum(
            category == "untracked" for _, category in included
        ),
        "gitlink_count": sum(path in gitlink_objects for path, _ in included),
        "excluded": excluded,
        "key_material_included": False,
    }
    summary_path = output / "snapshot-manifest.json"
    summary_path.write_text(
        json.dumps(summary, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    print(
        "SOURCE_SNAPSHOT_PASS "
        f"files={len(included)} archive_sha256={summary['source_archive_sha256']} "
        f"output={output}"
    )


if __name__ == "__main__":
    main()
