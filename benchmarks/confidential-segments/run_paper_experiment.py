#!/usr/bin/env python3
"""Run the frozen paper query contract under a strict wall-clock budget."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import os
import random
import re
import statistics
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Sequence


SCRIPT_DIR = Path(__file__).resolve().parent
QUERY_CONTRACT = SCRIPT_DIR / "paper_queries.json"
DATASET_MANIFEST = SCRIPT_DIR / "paper_dataset_manifest.json"
MANIFEST_BUILDER = SCRIPT_DIR / "build_paper_dataset_manifest.py"
PAPER_WARMUPS = 50
PAPER_MEASUREMENTS = 150
MAX_WALL_SECONDS = 90 * 60
REQUIRED_VARIANTS = frozenset(
    {
        "CompressIoTDB",
        "IoTDB",
        "Uncompressed",
        "Secure-Paper",
    }
)
OPTIONAL_VARIANTS = frozenset({"NoLate", "Secure-Selective"})
DEFAULT_PREFLIGHT_QUERY_IDS = ("Q1", "Q6", "Q10", "QT1", "QT2")
CLI_STARTUP_ESTIMATE_SECONDS = 2.0


@dataclass(frozen=True)
class Query:
    query_id: str
    dataset: str
    sql: str
    oracle_absolute_tolerance: float = 0.0
    oracle_relative_tolerance: float = 0.0
    peer_absolute_tolerance: float = 0.0
    peer_relative_tolerance: float = 0.0

    def oracle_tolerances(self, default_absolute: float, default_relative: float) -> tuple[float, float]:
        return (
            max(default_absolute, self.oracle_absolute_tolerance),
            max(default_relative, self.oracle_relative_tolerance),
        )

    def peer_tolerances(self, default_absolute: float, default_relative: float) -> tuple[float, float]:
        return (
            max(default_absolute, self.peer_absolute_tolerance),
            max(default_relative, self.peer_relative_tolerance),
        )


@dataclass(frozen=True)
class Variant:
    variant_id: str
    cli: tuple[str, ...]
    host: str
    port: int
    username: str
    password: str
    extra_args: tuple[str, ...]
    storage_roots: tuple[Path, ...]
    environment: dict[str, str]
    path_rewrites: tuple[tuple[str, str], ...]

    def rewrite_sql(self, sql: str) -> str:
        rewritten = sql
        for source, target in self.path_rewrites:
            rewritten = rewritten.replace(source, target)
        return rewritten

    def command(self, sql: str, query_timeout_ms: int) -> list[str]:
        return [
            *self.cli,
            "-h",
            self.host,
            "-p",
            str(self.port),
            "-u",
            self.username,
            "-pw",
            self.password,
            "-timeout",
            str(query_timeout_ms),
            *self.extra_args,
            "-e",
            sql,
        ]


@dataclass(frozen=True)
class QueryResult:
    elapsed_seconds: float
    rows: tuple[tuple[str, ...], ...]
    digest: str
    output: str


@dataclass(frozen=True)
class StorageSnapshot:
    tsfile_bytes: int
    total_bytes: int
    file_count: int
    metadata_digest: str


def load_queries(path: Path) -> list[Query]:
    document = json.loads(path.read_text(encoding="utf-8"))
    entries = [*document["real_queries"], *document["synthetic_queries"]]
    queries = []
    for entry in entries:
        sql = str(entry.get("sql", "")).strip()
        if not sql:
            raise ValueError(f"query {entry['id']} is not concretely instantiated")
        tolerances = {
            name: float(entry.get(name, 0.0))
            for name in (
                "oracle_absolute_tolerance",
                "oracle_relative_tolerance",
                "peer_absolute_tolerance",
                "peer_relative_tolerance",
            )
        }
        if any(not math.isfinite(value) or value < 0 for value in tolerances.values()):
            raise ValueError(f"query {entry['id']} has an invalid numeric tolerance")
        queries.append(
            Query(
                str(entry["id"]),
                str(entry["dataset"]),
                sql.rstrip(";"),
                **tolerances,
            )
        )
    expected = [*(f"Q{index}" for index in range(1, 11)), "QT1", "QT2", "QT3"]
    if [query.query_id for query in queries] != expected:
        raise ValueError("paper query contract must contain ordered Q1-Q10 and QT1-QT3")
    return queries


def load_variants(path: Path) -> tuple[list[Variant], str, str]:
    document = json.loads(path.read_text(encoding="utf-8"))
    variants = []
    for item in document.get("variants", []):
        rewrites = item.get("path_rewrites", {})
        if not isinstance(rewrites, dict) or any(
            not str(source).startswith("root.") or not str(target).startswith("root.")
            for source, target in rewrites.items()
        ):
            raise ValueError("path_rewrites must map root paths to root paths")
        variants.append(
            Variant(
                variant_id=str(item["id"]),
                cli=tuple(str(value) for value in item["cli"]),
                host=str(item.get("host", "127.0.0.1")),
                port=int(item["port"]),
                username=str(item.get("username", "root")),
                password=str(item.get("password", "root")),
                extra_args=tuple(str(value) for value in item.get("extra_args", [])),
                storage_roots=tuple(Path(value).resolve() for value in item.get("storage_roots", [])),
                environment={str(key): str(value) for key, value in item.get("environment", {}).items()},
                path_rewrites=tuple(
                    sorted(
                        ((str(source), str(target)) for source, target in rewrites.items()),
                        key=lambda pair: len(pair[0]),
                        reverse=True,
                    )
                ),
            )
        )
    ids = [variant.variant_id for variant in variants]
    if not variants or len(ids) != len(set(ids)):
        raise ValueError("variant ids must be non-empty and unique")
    missing = REQUIRED_VARIANTS.difference(ids)
    if missing:
        raise ValueError(f"paper experiment is missing variants: {sorted(missing)}")
    unknown = set(ids).difference(REQUIRED_VARIANTS | OPTIONAL_VARIANTS)
    if unknown:
        raise ValueError(f"paper experiment contains unknown variants: {sorted(unknown)}")
    if any(not variant.storage_roots for variant in variants):
        raise ValueError("every variant must declare storage_roots for the compression result")
    reference = str(document["reference_variant"])
    uncompressed = document.get("uncompressed_variant")
    if reference not in ids or (uncompressed is not None and str(uncompressed) not in ids):
        raise ValueError("reference/uncompressed variant is not configured")
    if reference != "CompressIoTDB" or str(uncompressed) != "Uncompressed":
        raise ValueError(
            "paper experiment requires CompressIoTDB as the throughput reference and "
            "Uncompressed as the correctness/compression oracle"
        )
    return variants, reference, str(uncompressed)


def parse_cli_table(output: str) -> tuple[tuple[str, ...], ...]:
    table = []
    for line in output.splitlines():
        stripped = line.strip()
        if stripped.startswith("|") and stripped.endswith("|"):
            table.append(tuple(cell.strip() for cell in stripped[1:-1].split("|")))
    if not table:
        raise ValueError("CLI output contains no result table")
    # IoTDB CLI prints exactly one header row before the data rows.
    return tuple(table[1:])


def result_digest(rows: Sequence[Sequence[str]]) -> str:
    digest = hashlib.sha256()
    for row in rows:
        for cell in row:
            digest.update(cell.encode("utf-8"))
            digest.update(b"\0")
        digest.update(b"\n")
    return digest.hexdigest()


def numeric(value: str) -> float | None:
    try:
        parsed = float(value)
    except ValueError:
        return None
    return parsed if math.isfinite(parsed) else None


def assert_equivalent(
    expected: Sequence[Sequence[str]],
    actual: Sequence[Sequence[str]],
    absolute_tolerance: float,
    relative_tolerance: float,
) -> None:
    if len(expected) != len(actual):
        raise AssertionError(f"row count differs: expected {len(expected)}, got {len(actual)}")
    for row_index, (expected_row, actual_row) in enumerate(zip(expected, actual)):
        if len(expected_row) != len(actual_row):
            raise AssertionError(f"column count differs at row {row_index}")
        for column_index, (expected_cell, actual_cell) in enumerate(zip(expected_row, actual_row)):
            if expected_cell == actual_cell:
                continue
            expected_number = numeric(expected_cell)
            actual_number = numeric(actual_cell)
            if expected_number is not None and actual_number is not None and math.isclose(
                expected_number,
                actual_number,
                abs_tol=absolute_tolerance,
                rel_tol=relative_tolerance,
            ):
                continue
            raise AssertionError(
                f"value differs at row {row_index}, column {column_index}: "
                f"{expected_cell!r} != {actual_cell!r}"
            )


def assert_query_equivalent(
    expected: Sequence[Sequence[str]],
    actual: Sequence[Sequence[str]],
    absolute_tolerance: float,
    relative_tolerance: float,
    variant_id: str,
    query_id: str,
) -> None:
    try:
        assert_equivalent(expected, actual, absolute_tolerance, relative_tolerance)
    except AssertionError as error:
        raise AssertionError(f"{variant_id}/{query_id}: {error}") from error


def verify_query_result(
    query: Query,
    variant_id: str,
    result: QueryResult,
    oracle_id: str,
    oracle: QueryResult,
    reference_id: str,
    reference: QueryResult,
    default_absolute_tolerance: float,
    default_relative_tolerance: float,
) -> None:
    oracle_absolute, oracle_relative = query.oracle_tolerances(
        default_absolute_tolerance, default_relative_tolerance
    )
    assert_query_equivalent(
        oracle.rows,
        result.rows,
        oracle_absolute,
        oracle_relative,
        f"{variant_id} versus {oracle_id}",
        query.query_id,
    )
    if variant_id in {oracle_id, reference_id}:
        return
    peer_absolute, peer_relative = query.peer_tolerances(
        default_absolute_tolerance, default_relative_tolerance
    )
    assert_query_equivalent(
        reference.rows,
        result.rows,
        peer_absolute,
        peer_relative,
        f"{variant_id} versus {reference_id}",
        query.query_id,
    )


class Runner:
    def __init__(self, deadline: float, query_timeout_seconds: float) -> None:
        self.deadline = deadline
        self.query_timeout_seconds = query_timeout_seconds

    def run(self, variant: Variant, sql: str) -> QueryResult:
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("experiment wall-clock budget exhausted")
        timeout = min(self.query_timeout_seconds, remaining)
        environment = os.environ.copy()
        environment.update(variant.environment)
        start = time.monotonic()
        try:
            completed = subprocess.run(
                variant.command(sql, max(1, int(timeout * 1000))),
                check=False,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                env=environment,
            )
        except subprocess.TimeoutExpired as error:
            raise TimeoutError(
                f"{variant.variant_id} query exceeded the {timeout:.1f}s limit: {sql}"
            ) from error
        elapsed = time.monotonic() - start
        if completed.returncode != 0:
            raise RuntimeError(
                f"{variant.variant_id} CLI failed with {completed.returncode}:\n{completed.stdout}"
            )
        rows = parse_cli_table(completed.stdout)
        return QueryResult(elapsed, rows, result_digest(rows), completed.stdout)


def verify_dataset(data_root: Path) -> str:
    completed = subprocess.run(
        [
            sys.executable,
            str(MANIFEST_BUILDER),
            "--data-root",
            str(data_root),
            "--output",
            str(DATASET_MANIFEST),
            "--verify",
        ],
        check=True,
        stdout=subprocess.PIPE,
        text=True,
        encoding="utf-8",
    )
    return completed.stdout.strip()


def storage_snapshot(roots: Iterable[Path]) -> StorageSnapshot:
    tsfile_bytes = 0
    total_bytes = 0
    seen: set[Path] = set()
    metadata: list[tuple[str, int, int]] = []
    for root in roots:
        if not root.exists():
            raise ValueError(f"storage root does not exist: {root}")
        candidates = [root] if root.is_file() else root.rglob("*")
        for path in candidates:
            if not path.is_file():
                continue
            resolved = path.resolve()
            if resolved in seen:
                continue
            seen.add(resolved)
            status = path.stat()
            size = status.st_size
            total_bytes += size
            if path.name.endswith(".tsfile"):
                tsfile_bytes += size
            metadata.append((str(resolved), size, status.st_mtime_ns))
    digest = hashlib.sha256()
    for path, size, modified in sorted(metadata):
        digest.update(path.encode("utf-8"))
        digest.update(b"\0")
        digest.update(str(size).encode("ascii"))
        digest.update(b"\0")
        digest.update(str(modified).encode("ascii"))
        digest.update(b"\n")
    return StorageSnapshot(tsfile_bytes, total_bytes, len(metadata), digest.hexdigest())


def result_from_evidence_log(path: Path) -> QueryResult:
    output = path.read_text(encoding="utf-8")
    rows = parse_cli_table(output)
    match = re.search(r"It costs ([0-9]+(?:\.[0-9]+)?)s", output)
    reported = float(match.group(1)) if match else 0.0
    return QueryResult(
        reported + CLI_STARTUP_ESTIMATE_SECONDS,
        rows,
        result_digest(rows),
        output,
    )


def load_correctness_evidence(
    evidence_dir: Path,
    output_dir: Path,
    variants: Sequence[Variant],
    queries: Sequence[Query],
    oracle_id: str,
    reference_id: str,
    manifest_status: str,
    storage: dict[str, StorageSnapshot],
) -> tuple[
    list[dict[str, object]],
    dict[str, QueryResult],
    dict[str, QueryResult],
    dict[tuple[str, str], float],
]:
    run = json.loads((evidence_dir / "run.json").read_text(encoding="utf-8"))
    if (
        run.get("status") != "PASS"
        or run.get("protocol") != "correctness-only"
        or run.get("manifest") != manifest_status
    ):
        raise ValueError("correctness evidence is not a passing run for the current manifest")
    correctness = json.loads(
        (evidence_dir / "correctness.json").read_text(encoding="utf-8")
    )
    expected_pairs = {
        (variant.variant_id, query.query_id) for variant in variants for query in queries
    }
    actual_pairs = {
        (str(row.get("variant")), str(row.get("query_id")))
        for row in correctness
        if row.get("status") == "PASS"
    }
    if actual_pairs != expected_pairs:
        raise ValueError("correctness evidence does not cover the current variant/query matrix")

    with (evidence_dir / "compression.csv").open(
        newline="", encoding="utf-8"
    ) as source:
        compression = {row["variant"]: row for row in csv.DictReader(source)}
    for variant in variants:
        row = compression.get(variant.variant_id)
        snapshot = storage[variant.variant_id]
        if row is None or (
            int(row["tsfile_bytes"]) != snapshot.tsfile_bytes
            or int(row["total_storage_bytes"]) != snapshot.total_bytes
            or int(row["file_count"]) != snapshot.file_count
        ):
            raise ValueError(
                f"correctness evidence storage differs for {variant.variant_id}"
            )

    timings: dict[tuple[str, str], float] = {}
    loaded: dict[tuple[str, str], QueryResult] = {}
    for variant in variants:
        for query in queries:
            name = f"correctness-{variant.variant_id}-{query.query_id}.log"
            result = result_from_evidence_log(evidence_dir / name)
            loaded[(variant.variant_id, query.query_id)] = result
            timings[(variant.variant_id, query.query_id)] = result.elapsed_seconds
            (output_dir / name).write_text(result.output, encoding="utf-8")
    (output_dir / "correctness.json").write_text(
        json.dumps(correctness, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    (output_dir / "correctness-source.json").write_text(
        json.dumps(
            {"source": str(evidence_dir), "status": "REUSED_AND_REVALIDATED"},
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    return (
        correctness,
        {
            query.query_id: loaded[(oracle_id, query.query_id)] for query in queries
        },
        {
            query.query_id: loaded[(reference_id, query.query_id)]
            for query in queries
        },
        timings,
    )


def verify_storage_unchanged(
    initial: dict[str, StorageSnapshot], variants: Sequence[Variant], output_dir: Path
) -> None:
    final = {variant.variant_id: storage_snapshot(variant.storage_roots) for variant in variants}
    mutated = [
        variant_id for variant_id, snapshot in final.items() if snapshot != initial[variant_id]
    ]
    if mutated:
        (output_dir / "storage-mutation.json").write_text(
            json.dumps({"status": "MUTATED", "variants": mutated}, indent=2) + "\n",
            encoding="utf-8",
        )
        raise RuntimeError(f"experimental storage changed during the run: {mutated}")


def coefficient_of_variation(values: Sequence[float]) -> float:
    mean = statistics.fmean(values)
    return 0.0 if mean == 0 else statistics.pstdev(values) / mean


def choose_protocol(
    medians: dict[tuple[str, str], float],
    remaining_seconds: float,
    require_exact: bool,
    short_warmups: int,
    short_measurements: int,
) -> tuple[str, int, int, float]:
    one_round = sum(medians.values())
    exact_eta = one_round * (PAPER_WARMUPS + PAPER_MEASUREMENTS) * 1.20
    if exact_eta <= remaining_seconds:
        return "paper-exact", PAPER_WARMUPS, PAPER_MEASUREMENTS, exact_eta
    if require_exact:
        raise TimeoutError(
            f"paper 50+150 protocol ETA {exact_eta:.1f}s exceeds remaining "
            f"budget {remaining_seconds:.1f}s"
        )
    short_eta = one_round * (short_warmups + short_measurements) * 1.20
    while short_measurements > 1 and short_eta > remaining_seconds:
        short_measurements -= 1
        short_eta = one_round * (short_warmups + short_measurements) * 1.20
    if short_eta > remaining_seconds:
        raise TimeoutError("even the bounded short protocol cannot fit the remaining budget")
    return "paper-aligned-short", short_warmups, short_measurements, exact_eta


def write_csv(path: Path, rows: list[dict[str, object]]) -> None:
    if not rows:
        return
    with path.open("w", newline="", encoding="utf-8") as output:
        writer = csv.DictWriter(output, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--data-root", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--max-wall-seconds", type=int, default=MAX_WALL_SECONDS)
    parser.add_argument("--query-timeout-seconds", type=float, default=60.0)
    parser.add_argument("--preflight-measurements", type=int, default=3)
    parser.add_argument("--preflight-max-seconds", type=int, default=8 * 60)
    parser.add_argument("--max-preflight-cv", type=float, default=0.25)
    parser.add_argument("--max-host-load-per-cpu", type=float, default=0.75)
    parser.add_argument("--ignore-host-load", action="store_true")
    parser.add_argument("--short-warmups", type=int, default=3)
    parser.add_argument("--short-measurements", type=int, default=10)
    parser.add_argument("--require-paper-exact", action="store_true")
    parser.add_argument("--absolute-tolerance", type=float, default=1e-8)
    parser.add_argument("--relative-tolerance", type=float, default=1e-8)
    parser.add_argument("--seed", type=int, default=84396816)
    parser.add_argument("--correctness-only", action="store_true")
    parser.add_argument("--correctness-evidence-dir", type=Path)
    parser.add_argument(
        "--preflight-query-ids",
        default=",".join(DEFAULT_PREFLIGHT_QUERY_IDS),
        help="comma-separated representative query ids for the bounded noise preflight",
    )
    return parser.parse_args()


def main() -> None:
    arguments = parse_arguments()
    if not 1 <= arguments.max_wall_seconds <= MAX_WALL_SECONDS:
        raise SystemExit(f"max wall time must be in [1, {MAX_WALL_SECONDS}] seconds")
    if arguments.preflight_measurements < 2:
        raise SystemExit("preflight requires at least two measurements")
    if not 1 <= arguments.preflight_max_seconds <= 8 * 60:
        raise SystemExit("preflight wall time must be in [1, 480] seconds")
    start = time.monotonic()
    deadline = start + arguments.max_wall_seconds
    output_dir = arguments.output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=False)

    queries = load_queries(QUERY_CONTRACT)
    query_ids = {query.query_id for query in queries}
    preflight_query_ids = tuple(
        query_id.strip()
        for query_id in arguments.preflight_query_ids.split(",")
        if query_id.strip()
    )
    if (
        not preflight_query_ids
        or len(preflight_query_ids) != len(set(preflight_query_ids))
        or not set(preflight_query_ids).issubset(query_ids)
    ):
        raise SystemExit("preflight query ids must be a non-empty unique contract subset")
    if arguments.correctness_only and arguments.correctness_evidence_dir is not None:
        raise SystemExit("correctness-only cannot reuse correctness evidence")
    variants, reference_id, uncompressed_id = load_variants(arguments.config.resolve())
    by_id = {variant.variant_id: variant for variant in variants}
    manifest_status = verify_dataset(arguments.data_root.resolve())
    initial_storage = {
        variant.variant_id: storage_snapshot(variant.storage_roots) for variant in variants
    }
    reference_size = initial_storage[reference_id].tsfile_bytes
    uncompressed_size = initial_storage[uncompressed_id].tsfile_bytes
    compression_rows = []
    for variant in variants:
        snapshot = initial_storage[variant.variant_id]
        compression_rows.append(
            {
                "variant": variant.variant_id,
                "tsfile_bytes": snapshot.tsfile_bytes,
                "total_storage_bytes": snapshot.total_bytes,
                "file_count": snapshot.file_count,
                "paper_cpr_compcolumn_over_uncompressed": (
                    ""
                    if uncompressed_size == 0
                    else f"{snapshot.tsfile_bytes / uncompressed_size:.9f}"
                ),
                "storage_vs_reference": (
                    ""
                    if reference_size == 0
                    else f"{snapshot.tsfile_bytes / reference_size:.9f}"
                ),
            }
        )
    # Compression is deterministic and independent of timing. Persist it once before any query so
    # a later correctness/noise failure does not encourage an unnecessary rerun.
    write_csv(output_dir / "compression.csv", compression_rows)
    load_per_cpu = os.getloadavg()[0] / max(1, os.cpu_count() or 1)
    if (
        not arguments.correctness_only
        and load_per_cpu > arguments.max_host_load_per_cpu
        and not arguments.ignore_host_load
    ):
        raise SystemExit(
            f"host-load preflight failed: load/cpu={load_per_cpu:.3f} > "
            f"{arguments.max_host_load_per_cpu:.3f}"
        )

    runner = Runner(deadline, arguments.query_timeout_seconds)
    oracle_id = uncompressed_id
    if arguments.correctness_evidence_dir is not None:
        correctness, references, encoded_references, correctness_timings = (
            load_correctness_evidence(
                arguments.correctness_evidence_dir.resolve(),
                output_dir,
                variants,
                queries,
                oracle_id,
                reference_id,
                manifest_status,
                initial_storage,
            )
        )
    else:
        correctness = []
        correctness_timings = {}
        references = {}
        for query in queries:
            result = runner.run(by_id[oracle_id], by_id[oracle_id].rewrite_sql(query.sql))
            references[query.query_id] = result
            correctness_timings[(oracle_id, query.query_id)] = result.elapsed_seconds
            (output_dir / f"correctness-{oracle_id}-{query.query_id}.log").write_text(
                result.output, encoding="utf-8"
            )
        encoded_references = {}
        for query in queries:
            result = runner.run(
                by_id[reference_id], by_id[reference_id].rewrite_sql(query.sql)
            )
            encoded_references[query.query_id] = result
            correctness_timings[(reference_id, query.query_id)] = result.elapsed_seconds
            (output_dir / f"correctness-{reference_id}-{query.query_id}.log").write_text(
                result.output, encoding="utf-8"
            )
        for variant in variants:
            for query in queries:
                if variant.variant_id == oracle_id:
                    result = references[query.query_id]
                elif variant.variant_id == reference_id:
                    result = encoded_references[query.query_id]
                else:
                    result = runner.run(variant, variant.rewrite_sql(query.sql))
                correctness_timings[(variant.variant_id, query.query_id)] = result.elapsed_seconds
                (output_dir / f"correctness-{variant.variant_id}-{query.query_id}.log").write_text(
                    result.output, encoding="utf-8"
                )
                verify_query_result(
                    query,
                    variant.variant_id,
                    result,
                    oracle_id,
                    references[query.query_id],
                    reference_id,
                    encoded_references[query.query_id],
                    arguments.absolute_tolerance,
                    arguments.relative_tolerance,
                )
                oracle_absolute, oracle_relative = query.oracle_tolerances(
                    arguments.absolute_tolerance, arguments.relative_tolerance
                )
                peer_absolute, peer_relative = query.peer_tolerances(
                    arguments.absolute_tolerance, arguments.relative_tolerance
                )
                correctness.append(
                    {
                        "variant": variant.variant_id,
                        "query_id": query.query_id,
                        "rows": len(result.rows),
                        "digest": result.digest,
                        "oracle_absolute_tolerance": oracle_absolute,
                        "oracle_relative_tolerance": oracle_relative,
                        "peer_absolute_tolerance": peer_absolute,
                        "peer_relative_tolerance": peer_relative,
                        "status": "PASS",
                    }
                )

    if arguments.correctness_only:
        verify_storage_unchanged(initial_storage, variants, output_dir)
        (output_dir / "correctness.json").write_text(
            json.dumps(correctness, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        (output_dir / "run.json").write_text(
            json.dumps(
                {
                    "status": "PASS",
                    "protocol": "correctness-only",
                    "paper_exact": False,
                    "correctness_oracle": oracle_id,
                    "wall_seconds": time.monotonic() - start,
                    "max_wall_seconds": arguments.max_wall_seconds,
                    "manifest": manifest_status,
                },
                indent=2,
                sort_keys=True,
            )
            + "\n",
            encoding="utf-8",
        )
        return

    preflight_queries = [
        query for query in queries if query.query_id in preflight_query_ids
    ]
    preflight_eta = (
        sum(
            correctness_timings[(variant.variant_id, query.query_id)]
            for variant in variants
            for query in preflight_queries
        )
        * arguments.preflight_measurements
        * 1.20
    )
    if preflight_eta > arguments.preflight_max_seconds:
        (output_dir / "preflight.json").write_text(
            json.dumps(
                {
                    "status": "ETA_EXCEEDS_PREFLIGHT_BUDGET",
                    "estimated_seconds": preflight_eta,
                    "budget_seconds": arguments.preflight_max_seconds,
                    "query_ids": list(preflight_query_ids),
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        raise SystemExit("preflight ETA exceeds the short noise-check budget")

    preflight: dict[tuple[str, str], list[float]] = {
        (variant.variant_id, query.query_id): []
        for variant in variants
        for query in preflight_queries
    }
    preflight_started = time.monotonic()
    schedule = [
        (round_index, query, variant)
        for round_index in range(arguments.preflight_measurements)
        for query in preflight_queries
        for variant in variants
    ]
    random.Random(arguments.seed).shuffle(schedule)
    for _, query, variant in schedule:
        result = runner.run(variant, variant.rewrite_sql(query.sql))
        verify_query_result(
            query,
            variant.variant_id,
            result,
            oracle_id,
            references[query.query_id],
            reference_id,
            encoded_references[query.query_id],
            arguments.absolute_tolerance,
            arguments.relative_tolerance,
        )
        preflight[(variant.variant_id, query.query_id)].append(result.elapsed_seconds)

    preflight_medians = {
        key: statistics.median(values) for key, values in preflight.items()
    }
    preflight_cv = {
        key: coefficient_of_variation(values) for key, values in preflight.items()
    }
    noisy = {
        key: value
        for key, value in preflight_cv.items()
        if value > arguments.max_preflight_cv
    }
    (output_dir / "preflight.json").write_text(
        json.dumps(
            {
                "status": "NOISY" if noisy else "PASS",
                "query_ids": list(preflight_query_ids),
                "measurements": arguments.preflight_measurements,
                "threshold": arguments.max_preflight_cv,
                "wall_seconds": time.monotonic() - preflight_started,
                "cv": {"/".join(key): value for key, value in preflight_cv.items()},
                "noisy": {"/".join(key): value for key, value in noisy.items()},
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    if noisy:
        raise SystemExit("noise preflight failed; correctness evidence was retained")

    eta_medians = dict(correctness_timings)
    eta_medians.update(preflight_medians)
    protocol, warmups, measurements, exact_eta = choose_protocol(
        eta_medians,
        deadline - time.monotonic(),
        arguments.require_paper_exact,
        arguments.short_warmups,
        arguments.short_measurements,
    )
    raw_rows: list[dict[str, object]] = []
    for query in queries:
        query_seed = arguments.seed ^ sum(query.query_id.encode("utf-8"))
        for warmup in range(warmups):
            order = variants[:]
            random.Random(query_seed ^ warmup).shuffle(order)
            for variant in order:
                runner.run(variant, variant.rewrite_sql(query.sql))
        for repetition in range(measurements):
            order = variants[:]
            random.Random(query_seed ^ (warmups + repetition)).shuffle(order)
            for variant in order:
                result = runner.run(variant, variant.rewrite_sql(query.sql))
                verify_query_result(
                    query,
                    variant.variant_id,
                    result,
                    oracle_id,
                    references[query.query_id],
                    reference_id,
                    encoded_references[query.query_id],
                    arguments.absolute_tolerance,
                    arguments.relative_tolerance,
                )
                raw_rows.append(
                    {
                        "protocol": protocol,
                        "variant": variant.variant_id,
                        "query_id": query.query_id,
                        "dataset": query.dataset,
                        "repetition": repetition,
                        "elapsed_seconds": f"{result.elapsed_seconds:.9f}",
                        "rows": len(result.rows),
                        "digest": result.digest,
                    }
                )

    latency_samples: dict[tuple[str, str], list[float]] = {}
    for variant in variants:
        for query in queries:
            latency_samples[(variant.variant_id, query.query_id)] = [
                float(row["elapsed_seconds"])
                for row in raw_rows
                if row["variant"] == variant.variant_id and row["query_id"] == query.query_id
            ]
    throughput = {
        key: len(values) / sum(values) for key, values in latency_samples.items()
    }
    throughput_rows = []
    for variant in variants:
        for query in queries:
            selected = latency_samples[(variant.variant_id, query.query_id)]
            total = sum(selected)
            query_throughput = throughput[(variant.variant_id, query.query_id)]
            throughput_rows.append(
                {
                    "protocol": protocol,
                    "variant": variant.variant_id,
                    "query_id": query.query_id,
                    "dataset": query.dataset,
                    "warmups": warmups,
                    "measurements": measurements,
                    "total_seconds": f"{total:.9f}",
                    "mean_latency_seconds": f"{statistics.fmean(selected):.9f}",
                    "median_latency_seconds": f"{statistics.median(selected):.9f}",
                    "throughput_qps": f"{query_throughput:.9f}",
                    "throughput_vs_compressiotdb": (
                        f"{query_throughput / throughput[(reference_id, query.query_id)]:.9f}"
                    ),
                    "throughput_vs_iotdb": (
                        f"{query_throughput / throughput[('IoTDB', query.query_id)]:.9f}"
                    ),
                }
            )

    verify_storage_unchanged(initial_storage, variants, output_dir)

    write_csv(output_dir / "raw.csv", raw_rows)
    write_csv(output_dir / "throughput.csv", throughput_rows)
    (output_dir / "correctness.json").write_text(
        json.dumps(correctness, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    (output_dir / "run.json").write_text(
        json.dumps(
            {
                "status": "PASS",
                "protocol": protocol,
                "paper_exact": protocol == "paper-exact",
                "warmups": warmups,
                "measurements": measurements,
                "paper_exact_eta_seconds_at_preflight": exact_eta,
                "preflight_query_ids": list(preflight_query_ids),
                "correctness_oracle": oracle_id,
                "wall_seconds": time.monotonic() - start,
                "max_wall_seconds": arguments.max_wall_seconds,
                "manifest": manifest_status,
                "host_load_per_cpu": load_per_cpu,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )


if __name__ == "__main__":
    main()
