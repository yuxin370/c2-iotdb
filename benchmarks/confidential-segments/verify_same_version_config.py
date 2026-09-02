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

"""Verify the normalized configuration delta for the same-version experiment."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any


SCRIPT_DIR = Path(__file__).resolve().parent
ALLOWED_PROPERTY_DIFFERENCES = {
    "cluster_name",
    "cn_consensus_port",
    "cn_internal_port",
    "cn_seed_config_node",
    "dn_data_region_consensus_port",
    "dn_internal_port",
    "dn_metric_prometheus_reporter_port",
    "dn_mpp_data_exchange_port",
    "dn_rpc_port",
    "dn_schema_region_consensus_port",
    "dn_seed_config_node",
}
CRITICAL_PROPERTIES = (
    "query_thread_count",
    "degree_of_query_parallelism",
    "sort_buffer_size_in_bytes",
    "timestamp_precision",
    "query_timeout_threshold",
    "wal_mode",
    "enable_seq_space_compaction",
    "enable_unseq_space_compaction",
    "enable_cross_space_compaction",
)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        while chunk := source.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def parse_properties(path: Path) -> dict[str, str]:
    properties: dict[str, str] = {}
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith("!"):
            continue
        separator = line.find("=")
        if separator < 0:
            separator = line.find(":")
        if separator < 0:
            raise ValueError(f"Malformed property in {path}: {raw_line}")
        key = line[:separator].strip()
        value = line[separator + 1 :].strip()
        if key in properties:
            raise ValueError(f"Duplicate property in {path}: {key}")
        properties[key] = value
    return properties


def conf_hashes(runtime: Path) -> dict[str, str]:
    root = runtime / "conf"
    return {
        path.relative_to(root).as_posix(): sha256_file(path)
        for path in sorted(item for item in root.rglob("*") if item.is_file())
        if path.name != "iotdb-system.properties"
    }


def compare(config_path: Path) -> dict[str, Any]:
    config = json.loads(config_path.read_text(encoding="utf-8"))
    variants = {item["id"]: item for item in config["variants"]}
    plain = variants["PLAIN_COMPRESSED"]
    secure = variants["WHOLE_PAGE_AEAD"]
    plain_runtime = Path(plain["runtime_root"])
    secure_runtime = Path(secure["runtime_root"])

    plain_properties_path = plain_runtime / "conf/iotdb-system.properties"
    secure_properties_path = secure_runtime / "conf/iotdb-system.properties"
    plain_properties = parse_properties(plain_properties_path)
    secure_properties = parse_properties(secure_properties_path)

    property_differences: list[dict[str, Any]] = []
    unexpected: list[dict[str, Any]] = []
    for key in sorted(set(plain_properties) | set(secure_properties)):
        plain_value = plain_properties.get(key)
        secure_value = secure_properties.get(key)
        if plain_value == secure_value:
            continue
        difference = {
            "scope": "iotdb-system.properties",
            "key": key,
            "plain": plain_value,
            "secure": secure_value,
            "allowed": key in ALLOWED_PROPERTY_DIFFERENCES,
        }
        property_differences.append(difference)
        if not difference["allowed"]:
            unexpected.append(difference)

    plain_conf = conf_hashes(plain_runtime)
    secure_conf = conf_hashes(secure_runtime)
    conf_file_differences: list[dict[str, Any]] = []
    for relative in sorted(set(plain_conf) | set(secure_conf)):
        if plain_conf.get(relative) == secure_conf.get(relative):
            continue
        difference = {
            "scope": "conf-tree-excluding-iotdb-system.properties",
            "key": relative,
            "plain_sha256": plain_conf.get(relative),
            "secure_sha256": secure_conf.get(relative),
            "allowed": False,
        }
        conf_file_differences.append(difference)
        unexpected.append(difference)

    critical: list[dict[str, Any]] = []
    for key in CRITICAL_PROPERTIES:
        plain_value = plain_properties.get(key)
        secure_value = secure_properties.get(key)
        critical.append(
            {
                "key": key,
                "plain": plain_value,
                "secure": secure_value,
                "equal": plain_value == secure_value,
                "evidence": (
                    "EXPLICIT_EQUAL"
                    if plain_value is not None
                    else "IDENTICAL_BINARY_DEFAULT"
                ),
            }
        )
        if plain_value != secure_value:
            unexpected.append(
                {
                    "scope": "critical-property",
                    "key": key,
                    "plain": plain_value,
                    "secure": secure_value,
                    "allowed": False,
                }
            )

    result: dict[str, Any] = {
        "schema_version": "CCDB-NORMALIZED-CONFIG-DIFF-1",
        "status": "PASS" if not unexpected else "FAIL",
        "plain_variant": plain["id"],
        "secure_variant": secure["id"],
        "plain_runtime": str(plain_runtime),
        "secure_runtime": str(secure_runtime),
        "allowed_property_keys": sorted(ALLOWED_PROPERTY_DIFFERENCES),
        "property_differences": property_differences,
        "conf_file_differences": conf_file_differences,
        "unexpected_differences": unexpected,
        "critical_settings": critical,
        "datanode_env_sha256": {
            plain["id"]: plain_conf["datanode-env.sh"],
            secure["id"]: secure_conf["datanode-env.sh"],
        },
        "confignode_env_sha256": {
            plain["id"]: plain_conf["confignode-env.sh"],
            secure["id"]: secure_conf["confignode-env.sh"],
        },
        "variant_only_differences": {
            "dataset_root": {
                plain["id"]: plain["dataset_root"],
                secure["id"]: secure["dataset_root"],
            },
            "jdbc_url": {
                plain["id"]: plain["jdbc_url"],
                secure["id"]: secure["jdbc_url"],
            },
            "layout": {
                plain["id"]: plain["layout"],
                secure["id"]: secure["layout"],
            },
            "security": {
                plain["id"]: plain["security"],
                secure["id"]: secure["security"],
            },
        },
        "master_key_material_included": False,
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
    output = arguments.output.resolve()
    if output.exists():
        raise FileExistsError(f"Refusing to overwrite existing evidence: {output}")
    result = compare(arguments.config.resolve())
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    if result["status"] != "PASS":
        raise SystemExit(f"CONFIG_DIFF_FAIL output={output}")
    print(
        "CONFIG_DIFF_PASS "
        f"allowed={len(result['property_differences'])} unexpected=0 output={output}"
    )


if __name__ == "__main__":
    main()
