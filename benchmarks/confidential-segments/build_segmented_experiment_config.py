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

"""Build a same-file ALL/SELECTIVE benchmark configuration for one corpus."""

from __future__ import annotations

import argparse
import json
from pathlib import Path


VARIANTS = ("SEGMENT_AEAD_ALL", "SEGMENT_AEAD_SELECTIVE")


def existing_directory(value: str) -> Path:
    path = Path(value).resolve()
    if not path.is_dir():
        raise argparse.ArgumentTypeError(f"not a directory: {path}")
    return path


def existing_file(value: str) -> Path:
    path = Path(value).resolve()
    if not path.is_file():
        raise argparse.ArgumentTypeError(f"not a file: {path}")
    return path


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--runtime-root", type=existing_directory, required=True)
    parser.add_argument("--dataset-root", type=existing_directory, required=True)
    parser.add_argument("--dataset-manifest", type=existing_file, required=True)
    parser.add_argument("--query-catalog", type=existing_file, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--granularity-label", required=True)
    parser.add_argument("--segment-logical-positions", type=int, required=True)
    parser.add_argument(
        "--classification",
        choices=("MECHANISM_DIAGNOSTIC", "GRANULARITY_TUNING", "FORMAL_RESULT"),
        required=True,
    )
    parser.add_argument("--warmups", type=int, default=3)
    parser.add_argument("--measurements", type=int, default=5)
    parser.add_argument("--port", type=int, default=7469)
    arguments = parser.parse_args()

    if not 0 <= arguments.segment_logical_positions <= 16 * 1024 * 1024:
        raise SystemExit("segment logical positions must be in [0,16777216]")
    if arguments.warmups < 0 or arguments.measurements <= 0:
        raise SystemExit("warmups must be non-negative and measurements positive")
    if not 1 <= arguments.port <= 65535:
        raise SystemExit("port must be in [1,65535]")
    output = arguments.output.resolve()
    if output.exists() or not output.parent.is_dir():
        raise SystemExit("output must be new and its parent must exist")

    pairing = json.loads(arguments.dataset_manifest.read_text(encoding="utf-8"))
    if pairing.get("single_corpus_for_modes") != list(VARIANTS):
        raise SystemExit("dataset manifest does not bind the same corpus to both modes")
    if int(pairing.get("segment_logical_positions", 0)) != arguments.segment_logical_positions:
        raise SystemExit("configured granularity does not match the pairing manifest")

    jdbc_url = f"jdbc:iotdb://127.0.0.1:{arguments.port}/"
    variants = [
        {
            "id": variant,
            "layout": "SEGMENTED_AUTHENTICATED",
            "runtime_root": str(arguments.runtime_root),
            "dataset_root": str(arguments.dataset_root),
            "jdbc_url": jdbc_url,
            "username": "root",
            "password": "root",
        }
        for variant in VARIANTS
    ]
    document = {
        "schema_version": "CCDB-SEGMENTED-MECHANISM-2",
        "iotdb_version": "2.0.11-SNAPSHOT",
        "reference_variant": "SEGMENT_AEAD_ALL",
        "query_catalog": str(arguments.query_catalog),
        "dataset_manifest": str(arguments.dataset_manifest),
        "granularity": {
            "label": arguments.granularity_label,
            "segment_logical_positions": arguments.segment_logical_positions,
        },
        "measurement": {
            "warmups": arguments.warmups,
            "measurements": arguments.measurements,
            "seed": 20260827,
            "result_classification": arguments.classification,
        },
        "same_file_modes": True,
        "variants": variants,
    }
    output.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(
        "SEGMENTED_CONFIG_READY "
        f"granularity={arguments.granularity_label} "
        f"logical_positions={arguments.segment_logical_positions} output={output}"
    )


if __name__ == "__main__":
    main()
