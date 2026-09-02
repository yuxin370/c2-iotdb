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

"""Bind one segmented authenticated corpus to its exact plain V4 source files."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path


def digest(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as source:
        while chunk := source.read(8 * 1024 * 1024):
            value.update(chunk)
    return value.hexdigest()


def tsfiles(root: Path) -> dict[str, Path]:
    return {
        str(path.relative_to(root)): path
        for path in sorted(root.rglob("*.tsfile"))
        if path.is_file()
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--target", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--segment-logical-positions", type=int, default=0)
    arguments = parser.parse_args()

    if not 0 <= arguments.segment_logical_positions <= 16 * 1024 * 1024:
        raise SystemExit("segment logical positions must be in [0,16777216]")

    source = arguments.source.resolve()
    target = arguments.target.resolve()
    source_files = tsfiles(source)
    target_files = tsfiles(target)
    if not source_files or source_files.keys() != target_files.keys():
        missing = sorted(source_files.keys() - target_files.keys())
        extra = sorted(target_files.keys() - source_files.keys())
        raise SystemExit(f"TsFile pairing mismatch: missing={missing[:3]} extra={extra[:3]}")

    pairs = []
    source_bytes = 0
    target_bytes = 0
    for relative in source_files:
        plain = source_files[relative]
        segmented = target_files[relative]
        plain_size = plain.stat().st_size
        segmented_size = segmented.stat().st_size
        source_bytes += plain_size
        target_bytes += segmented_size
        pairs.append(
            {
                "relative_path": relative,
                "plain_v4_bytes": plain_size,
                "plain_v4_sha256": digest(plain),
                "segmented_bytes": segmented_size,
                "segmented_sha256": digest(segmented),
            }
        )

    document = {
        "schema_version": "CCDB-SEGMENTED-PAIRING-1",
        "layout": "SEGMENTED_AUTHENTICATED",
        "segment_logical_positions": arguments.segment_logical_positions,
        "segment_granularity": (
            "ADAPTIVE"
            if arguments.segment_logical_positions == 0
            else "FIXED_LOGICAL_POSITION_CAP"
        ),
        "single_corpus_for_modes": ["SEGMENT_AEAD_ALL", "SEGMENT_AEAD_SELECTIVE"],
        "source_root": str(source),
        "target_root": str(target),
        "file_count": len(pairs),
        "source_bytes": source_bytes,
        "target_bytes": target_bytes,
        "storage_ratio": target_bytes / source_bytes,
        "pairs": pairs,
    }
    arguments.output.write_text(
        json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(
        "SEGMENTED_PAIRING_PASS "
        f"files={len(pairs)} source_bytes={source_bytes} target_bytes={target_bytes} "
        f"ratio={target_bytes / source_bytes:.6f} output={arguments.output}"
    )


if __name__ == "__main__":
    main()
