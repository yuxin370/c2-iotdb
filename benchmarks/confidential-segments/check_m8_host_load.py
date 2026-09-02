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
"""Reject a busy Linux host before M8 performs any build or data generation."""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path


class HostLoadError(ValueError):
    """The host utilization sample is invalid."""


def parse_cpu_totals(line: str) -> tuple[int, int]:
    fields = line.split()
    if len(fields) < 9 or fields[0] != "cpu":
        raise HostLoadError("invalid aggregate /proc/stat CPU line")
    try:
        counters = [int(field) for field in fields[1:]]
    except ValueError as error:
        raise HostLoadError("non-integer aggregate /proc/stat CPU counter") from error
    total = sum(counters)
    idle = counters[3] + counters[4]
    return total, idle


def cpu_utilization(before: tuple[int, int], after: tuple[int, int]) -> float:
    total_delta = after[0] - before[0]
    idle_delta = after[1] - before[1]
    if total_delta <= 0 or idle_delta < 0 or idle_delta > total_delta:
        raise HostLoadError("invalid aggregate CPU counter delta")
    return (total_delta - idle_delta) / total_delta


def parse_cpu_set(value: str) -> set[int]:
    result: set[int] = set()
    for item in value.split(","):
        item = item.strip()
        if not item:
            raise HostLoadError("CPU set contains an empty item")
        if "-" in item:
            bounds = item.split("-", 1)
            try:
                first, last = (int(bound) for bound in bounds)
            except ValueError as error:
                raise HostLoadError(f"invalid CPU range: {item}") from error
            if first < 0 or last < first:
                raise HostLoadError(f"invalid CPU range: {item}")
            result.update(range(first, last + 1))
        else:
            try:
                cpu = int(item)
            except ValueError as error:
                raise HostLoadError(f"invalid CPU identifier: {item}") from error
            if cpu < 0:
                raise HostLoadError(f"invalid CPU identifier: {item}")
            result.add(cpu)
    if not result:
        raise HostLoadError("CPU set must not be empty")
    return result


def read_cpu_totals(cpu_set: set[int] | None = None) -> tuple[int, int]:
    with Path("/proc/stat").open(encoding="utf-8") as source:
        lines = source.readlines()
    if cpu_set is None:
        return parse_cpu_totals(lines[0])
    selected: dict[int, tuple[int, int]] = {}
    for line in lines[1:]:
        fields = line.split()
        if not fields or not fields[0].startswith("cpu") or not fields[0][3:].isdigit():
            continue
        cpu = int(fields[0][3:])
        if cpu in cpu_set:
            selected[cpu] = parse_cpu_totals("cpu " + " ".join(fields[1:]))
    missing = cpu_set - selected.keys()
    if missing:
        raise HostLoadError(f"CPU set references unavailable CPUs: {sorted(missing)}")
    return (
        sum(total for total, _ in selected.values()),
        sum(idle for _, idle in selected.values()),
    )


def read_cpu_totals_by_cpu(cpu_set: set[int] | None = None) -> dict[int, tuple[int, int]]:
    selected: dict[int, tuple[int, int]] = {}
    with Path("/proc/stat").open(encoding="utf-8") as source:
        for line in source:
            fields = line.split()
            if not fields or not fields[0].startswith("cpu") or not fields[0][3:].isdigit():
                continue
            cpu = int(fields[0][3:])
            if cpu_set is None or cpu in cpu_set:
                selected[cpu] = parse_cpu_totals("cpu " + " ".join(fields[1:]))
    if cpu_set is not None:
        missing = cpu_set - selected.keys()
        if missing:
            raise HostLoadError(f"CPU set references unavailable CPUs: {sorted(missing)}")
    if not selected:
        raise HostLoadError("no CPU counters were selected")
    return selected


def evaluate(
    utilization: float,
    maximum: float,
    sample_seconds: float,
    maximum_core_utilization: float | None = None,
    hottest_cpu: int | None = None,
) -> dict[str, object]:
    if not 0.0 <= utilization <= 1.0:
        raise HostLoadError("CPU utilization must be in [0, 1]")
    if not 0.0 < maximum < 1.0:
        raise HostLoadError("maximum CPU utilization must be in (0, 1)")
    if maximum_core_utilization is None:
        maximum_core_utilization = utilization
    if not 0.0 <= maximum_core_utilization <= 1.0:
        raise HostLoadError("maximum core utilization must be in [0, 1]")
    failures = []
    if utilization > maximum:
        failures.append("average_cpu_utilization")
    if maximum_core_utilization > maximum:
        failures.append("maximum_observed_core_utilization")
    return {
        "schema_version": "CCDB-M8-HOST-LOAD-2",
        "status": "PASS" if not failures else "FAIL",
        "cpu_utilization": utilization,
        "average_cpu_utilization": utilization,
        "maximum_observed_core_utilization": maximum_core_utilization,
        "hottest_cpu": hottest_cpu,
        "maximum_cpu_utilization": maximum,
        "sample_seconds": sample_seconds,
        "failure_reasons": failures,
    }


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--max-utilization", type=float, default=0.75)
    parser.add_argument("--sample-seconds", type=float, default=1.0)
    parser.add_argument("--cpu-set", help="Optional Linux CPU list, for example 0-15,32-47")
    return parser.parse_args()


def main() -> int:
    arguments = parse_arguments()
    if not 0.1 <= arguments.sample_seconds <= 10.0:
        raise SystemExit("sample duration must be between 0.1 and 10 seconds")
    try:
        cpu_set = parse_cpu_set(arguments.cpu_set) if arguments.cpu_set else None
    except HostLoadError as error:
        raise SystemExit(str(error)) from error
    before_by_cpu = read_cpu_totals_by_cpu(cpu_set)
    time.sleep(arguments.sample_seconds)
    after_by_cpu = read_cpu_totals_by_cpu(cpu_set)
    per_cpu_utilization = {
        cpu: cpu_utilization(before_by_cpu[cpu], after_by_cpu[cpu]) for cpu in before_by_cpu
    }
    aggregate_before = (
        sum(total for total, _ in before_by_cpu.values()),
        sum(idle for _, idle in before_by_cpu.values()),
    )
    aggregate_after = (
        sum(total for total, _ in after_by_cpu.values()),
        sum(idle for _, idle in after_by_cpu.values()),
    )
    hottest_cpu = max(per_cpu_utilization, key=per_cpu_utilization.__getitem__)
    report = evaluate(
        cpu_utilization(aggregate_before, aggregate_after),
        arguments.max_utilization,
        arguments.sample_seconds,
        per_cpu_utilization[hottest_cpu],
        hottest_cpu,
    )
    report["cpu_set"] = arguments.cpu_set or "ALL"
    arguments.output.parent.mkdir(parents=True, exist_ok=True)
    arguments.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(report, sort_keys=True))
    return 0 if report["status"] == "PASS" else 2


if __name__ == "__main__":
    raise SystemExit(main())
