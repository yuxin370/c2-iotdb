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

"""Flip one authenticated payload byte in an explicitly isolated IoTDB runtime."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
from typing import Any


MARKER = b"ASC1"
PAYLOAD_PROBE_OFFSET = 64


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def isolated_data_root(runtime: Path) -> Path:
    resolved = runtime.resolve()
    if "security-health-runtime" not in resolved.name:
        raise ValueError("refusing to modify a runtime not named '*security-health-runtime*'")
    data_root = resolved / "data" / "datanode" / "data"
    if not data_root.is_dir():
        raise ValueError(f"DataNode data directory does not exist: {data_root}")
    return data_root


def select_target(data_root: Path) -> tuple[Path, int]:
    candidates = sorted(
        (path for path in data_root.rglob("*.tsfile") if "root.air" in path.parts),
        key=lambda path: (path.stat().st_size, str(path)),
    )
    for candidate in candidates:
        with candidate.open("rb") as source:
            contents = source.read()
        marker_offset = contents.find(MARKER)
        tamper_offset = marker_offset + PAYLOAD_PROBE_OFFSET
        if marker_offset >= 0 and tamper_offset < len(contents):
            return candidate, tamper_offset
    raise ValueError("no root.air authenticated TsFile with an ASC1 container was found")


def corrupt(runtime: Path, backup: Path, manifest: Path) -> dict[str, Any]:
    data_root = isolated_data_root(runtime)
    if backup.exists() or manifest.exists():
        raise ValueError("backup and manifest outputs must not already exist")
    target, tamper_offset = select_target(data_root)
    backup.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(target, backup)
    original_sha256 = sha256(target)
    with target.open("r+b") as output:
        output.seek(tamper_offset)
        original_byte = output.read(1)
        if len(original_byte) != 1:
            raise ValueError("tamper offset is outside the selected file")
        output.seek(tamper_offset)
        output.write(bytes((original_byte[0] ^ 1,)))
        output.flush()
        os.fsync(output.fileno())
    document = {
        "schema_version": "CCDB-DATANODE-TAMPER-1",
        "runtime": str(runtime.resolve()),
        "data_root": str(data_root),
        "target": str(target.resolve()),
        "target_relative": str(target.resolve().relative_to(data_root)),
        "backup": str(backup.resolve()),
        "tamper_offset": tamper_offset,
        "original_byte": original_byte[0],
        "original_sha256": original_sha256,
        "tampered_sha256": sha256(target),
    }
    manifest.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return document


def restore(runtime: Path, manifest: Path) -> dict[str, Any]:
    data_root = isolated_data_root(runtime)
    document = json.loads(manifest.read_text(encoding="utf-8"))
    if document.get("runtime") != str(runtime.resolve()):
        raise ValueError("manifest runtime does not match the requested isolated runtime")
    target = Path(document["target"]).resolve()
    target.relative_to(data_root)
    backup = Path(document["backup"]).resolve()
    if not backup.is_file():
        raise ValueError(f"backup does not exist: {backup}")
    shutil.copy2(backup, target)
    restored_sha256 = sha256(target)
    if restored_sha256 != document["original_sha256"]:
        raise ValueError("restored file hash does not match the original")
    document["restored_sha256"] = restored_sha256
    document["restored"] = True
    manifest.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return document


def main() -> None:
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="operation", required=True)
    corrupt_parser = subparsers.add_parser("corrupt")
    corrupt_parser.add_argument("--runtime", type=Path, required=True)
    corrupt_parser.add_argument("--backup", type=Path, required=True)
    corrupt_parser.add_argument("--manifest", type=Path, required=True)
    restore_parser = subparsers.add_parser("restore")
    restore_parser.add_argument("--runtime", type=Path, required=True)
    restore_parser.add_argument("--manifest", type=Path, required=True)
    arguments = parser.parse_args()
    if arguments.operation == "corrupt":
        result = corrupt(arguments.runtime, arguments.backup, arguments.manifest)
    else:
        result = restore(arguments.runtime, arguments.manifest)
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
