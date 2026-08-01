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

"""Offline-only validation of the pinned M8 NAB real-sensor CSV."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import os
import sys
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Any


SCHEMA = "ccdb-m8-real-sensor-manifest-v1"
EXPECTED_SHA256 = "92bf5b87fc7f9bba8ca0b7ec63ccaac8cb4a1371a258e8c29a10ae9c018d82a4"
EXPECTED_HEADER = ("timestamp", "value")
EXPECTED_DATA_ROWS = 22_695
EXPECTED_VALUE_COUNT = 22_695
EXPECTED_BYTES = 732_223


class ValidationError(Exception):
    pass


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def inspect_csv(path: Path) -> dict[str, Any]:
    header: tuple[str, ...] = ()
    data_rows = 0
    value_count = 0
    parse_errors: list[str] = []
    try:
        with path.open(newline="", encoding="utf-8") as source:
            reader = csv.reader(source)
            first = next(reader, None)
            header = tuple(first or ())
            for line_number, row in enumerate(reader, 2):
                data_rows += 1
                if len(row) != 2:
                    parse_errors.append(f"line {line_number}: expected exactly two columns")
                    continue
                try:
                    datetime.fromisoformat(row[0])
                except ValueError:
                    parse_errors.append(f"line {line_number}: invalid timestamp")
                try:
                    value = float(row[1])
                    if not math.isfinite(value):
                        raise ValueError
                    value_count += 1
                except ValueError:
                    parse_errors.append(f"line {line_number}: invalid finite numeric value")
    except UnicodeDecodeError as error:
        parse_errors.append(f"input is not UTF-8: {error}")
    return {
        "header": list(header),
        "data_rows": data_rows,
        "value_count": value_count,
        "parse_errors": parse_errors,
    }


def validate(input_path: Path) -> tuple[dict[str, Any], int]:
    expected = {
        "sha256": EXPECTED_SHA256,
        "header": list(EXPECTED_HEADER),
        "data_rows": EXPECTED_DATA_ROWS,
        "value_count": EXPECTED_VALUE_COUNT,
        "bytes": EXPECTED_BYTES,
    }
    result: dict[str, Any] = {
        "schema": SCHEMA,
        "input_path": str(input_path),
        "network_access": False,
        "expected": expected,
        "actual": None,
        "validation_status": "MISSING",
        "errors": [],
    }
    if not input_path.is_file():
        result["errors"] = [
            f"Provide the pinned machine_temperature_system_failure.csv at {input_path}; "
            f"required SHA-256={EXPECTED_SHA256}, header=timestamp,value, "
            f"data rows={EXPECTED_DATA_ROWS}, value count={EXPECTED_VALUE_COUNT}."
        ]
        return result, 2
    if input_path.is_symlink():
        result["validation_status"] = "FAIL"
        result["errors"] = ["symbolic-link inputs are not accepted for a frozen dataset manifest"]
        return result, 1
    actual = inspect_csv(input_path)
    actual["sha256"] = sha256_file(input_path)
    actual["bytes"] = input_path.stat().st_size
    result["actual"] = actual
    errors = list(actual["parse_errors"])
    if actual["sha256"] != EXPECTED_SHA256:
        errors.append("SHA-256 does not match the frozen dataset")
    if tuple(actual["header"]) != EXPECTED_HEADER:
        errors.append("CSV header does not exactly match timestamp,value")
    if actual["data_rows"] != EXPECTED_DATA_ROWS:
        errors.append("CSV data-row count does not match the frozen dataset")
    if actual["value_count"] != EXPECTED_VALUE_COUNT:
        errors.append("parsed value count does not match the frozen dataset")
    if actual["bytes"] != EXPECTED_BYTES:
        errors.append("file length does not match the frozen dataset")
    result["errors"] = errors
    result["validation_status"] = "PASS" if not errors else "FAIL"
    return result, 0 if not errors else 1


def write_manifest(output_directory: Path, value: dict[str, Any]) -> Path:
    output_directory.mkdir(parents=True, exist_ok=True)
    destination = output_directory / "real-sensor-manifest.json"
    if destination.exists():
        raise ValidationError(f"refusing to overwrite {destination}")
    descriptor, temporary = tempfile.mkstemp(
        prefix=".real-sensor-manifest.", suffix=".tmp", dir=output_directory
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as target:
            json.dump(value, target, indent=2, sort_keys=True)
            target.write("\n")
            target.flush()
            os.fsync(target.fileno())
        Path(temporary).replace(destination)
    finally:
        Path(temporary).unlink(missing_ok=True)
    return destination


def parser() -> argparse.ArgumentParser:
    value = argparse.ArgumentParser()
    value.add_argument("--input", required=True, type=Path)
    value.add_argument("--output", required=True, type=Path)
    return value


def main() -> int:
    arguments = parser().parse_args()
    try:
        input_path = arguments.input.expanduser().resolve()
        output_directory = arguments.output.expanduser().resolve()
        manifest, status = validate(input_path)
        destination = write_manifest(output_directory, manifest)
        if status == 0:
            print(
                f"REAL SENSOR DATASET: PASS; manifest={destination}; "
                f"sha256={manifest['actual']['sha256']}; rows={manifest['actual']['data_rows']}"
            )
        else:
            print(manifest["errors"][0], file=sys.stderr)
            if status != 2:
                print(f"real-sensor manifest: {destination}", file=sys.stderr)
        return status
    except (OSError, ValidationError) as error:
        print(f"real-sensor validation failed: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
