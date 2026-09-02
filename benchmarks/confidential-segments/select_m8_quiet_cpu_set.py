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

"""Select quiet physical CPU cores on one NUMA node, then freeze their assignment."""

from __future__ import annotations

import argparse
import json
import statistics
import time
from pathlib import Path
from typing import Any

from check_m8_host_load import cpu_utilization, parse_cpu_set, read_cpu_totals_by_cpu


class CpuSelectionError(ValueError):
    """No valid isolated CPU partition can be selected."""


def format_cpu_set(cpus: list[int]) -> str:
    if not cpus:
        raise CpuSelectionError("CPU set must not be empty")
    ordered = sorted(cpus)
    ranges: list[str] = []
    first = previous = ordered[0]
    for cpu in ordered[1:]:
        if cpu == previous + 1:
            previous = cpu
            continue
        ranges.append(str(first) if first == previous else f"{first}-{previous}")
        first = previous = cpu
    ranges.append(str(first) if first == previous else f"{first}-{previous}")
    return ",".join(ranges)


def read_topology(cpus: set[int]) -> dict[int, tuple[int, int, int]]:
    node_by_cpu: dict[int, int] = {}
    for node_path in Path("/sys/devices/system/node").glob("node[0-9]*"):
        node = int(node_path.name[4:])
        cpu_list = node_path / "cpulist"
        if cpu_list.is_file():
            for cpu in parse_cpu_set(cpu_list.read_text(encoding="utf-8").strip()):
                node_by_cpu[cpu] = node
    topology: dict[int, tuple[int, int, int]] = {}
    for cpu in cpus:
        cpu_path = Path(f"/sys/devices/system/cpu/cpu{cpu}/topology")
        try:
            package = int((cpu_path / "physical_package_id").read_text(encoding="utf-8"))
            core = int((cpu_path / "core_id").read_text(encoding="utf-8"))
            node = node_by_cpu[cpu]
        except (FileNotFoundError, KeyError, ValueError) as error:
            raise CpuSelectionError(f"missing topology for CPU {cpu}") from error
        topology[cpu] = (node, package, core)
    return topology


def select_partition(
    topology: dict[int, tuple[int, int, int]],
    samples: dict[int, list[float]],
    server_count: int,
    client_count: int,
    maximum_core_utilization: float,
    required_numa_node: int | None = None,
) -> dict[str, Any]:
    required = server_count + client_count
    if server_count < 1 or client_count < 1:
        raise CpuSelectionError("server and client CPU counts must be positive")
    if not 0.0 < maximum_core_utilization < 1.0:
        raise CpuSelectionError("maximum core utilization must be in (0, 1)")
    representatives: dict[tuple[int, int, int], tuple[tuple[float, float, int], int]] = {}
    for cpu, location in topology.items():
        values = samples.get(cpu)
        if not values:
            raise CpuSelectionError(f"CPU {cpu} has no utilization samples")
        score = (max(values), statistics.mean(values), cpu)
        previous = representatives.get(location)
        if previous is None or score < previous[0]:
            representatives[location] = (score, cpu)

    by_node: dict[int, list[tuple[tuple[float, float, int], int]]] = {}
    for (node, _, _), candidate in representatives.items():
        if candidate[0][0] <= maximum_core_utilization:
            by_node.setdefault(node, []).append(candidate)
    choices: list[tuple[tuple[float, float, int], int, list[int]]] = []
    for node, candidates in by_node.items():
        if required_numa_node is not None and node != required_numa_node:
            continue
        candidates.sort()
        if len(candidates) < required:
            continue
        selected = [cpu for _, cpu in candidates[:required]]
        selected_scores = [score for score, _ in candidates[:required]]
        choices.append(
            (
                (
                    max(score[0] for score in selected_scores),
                    statistics.mean(score[1] for score in selected_scores),
                    node,
                ),
                node,
                selected,
            )
        )
    if not choices:
        available = {node: len(candidates) for node, candidates in by_node.items()}
        raise CpuSelectionError(
            f"no NUMA node has {required} quiet physical cores; available={available}"
        )
    score, node, selected = min(choices)
    server = sorted(selected[:server_count])
    client = sorted(selected[server_count:])
    return {
        "numa_node": node,
        "server_cpus": server,
        "client_cpus": client,
        "server_cpu_set": format_cpu_set(server),
        "client_cpu_set": format_cpu_set(client),
        "maximum_selected_core_utilization": score[0],
        "mean_selected_core_utilization": score[1],
    }


def sample_all_cpus(sample_count: int, sample_seconds: float) -> dict[int, list[float]]:
    samples: dict[int, list[float]] = {}
    for _ in range(sample_count):
        before = read_cpu_totals_by_cpu()
        time.sleep(sample_seconds)
        after = read_cpu_totals_by_cpu()
        for cpu in before:
            samples.setdefault(cpu, []).append(cpu_utilization(before[cpu], after[cpu]))
    return samples


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--server-count", type=int, default=16)
    parser.add_argument("--client-count", type=int, default=4)
    parser.add_argument("--sample-count", type=int, default=5)
    parser.add_argument("--sample-seconds", type=float, default=2.0)
    parser.add_argument("--max-core-utilization", type=float, default=0.75)
    parser.add_argument("--numa-node", type=int, help="Require capacity on this NUMA node")
    arguments = parser.parse_args()
    if arguments.sample_count < 1 or not 0.1 <= arguments.sample_seconds <= 10.0:
        raise SystemExit("sample count must be positive and duration must be in [0.1, 10]")
    samples = sample_all_cpus(arguments.sample_count, arguments.sample_seconds)
    topology = read_topology(set(samples))
    try:
        selection = select_partition(
            topology,
            samples,
            arguments.server_count,
            arguments.client_count,
            arguments.max_core_utilization,
            arguments.numa_node,
        )
    except CpuSelectionError as error:
        report = {
            "schema_version": "CCDB-M8-CPU-SELECTION-1",
            "status": "FAIL",
            "reason": str(error),
        }
        arguments.output.parent.mkdir(parents=True, exist_ok=True)
        arguments.output.write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        print(json.dumps(report, sort_keys=True))
        return 2
    report = {
        "schema_version": "CCDB-M8-CPU-SELECTION-1",
        "status": "PASS",
        "selection_policy": "QUIET_ONE_LOGICAL_CPU_PER_PHYSICAL_CORE_SINGLE_NUMA",
        "sample_count": arguments.sample_count,
        "sample_seconds": arguments.sample_seconds,
        "maximum_allowed_core_utilization": arguments.max_core_utilization,
        **selection,
        "selected_cpu_utilization": {
            str(cpu): samples[cpu]
            for cpu in selection["server_cpus"] + selection["client_cpus"]
        },
    }
    arguments.output.parent.mkdir(parents=True, exist_ok=True)
    arguments.output.write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
