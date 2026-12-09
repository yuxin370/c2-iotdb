#!/usr/bin/env python3
"""Run the third-draft QT4 or QT1 JDBC experiment in a fresh, private tree-model instance."""
import argparse
from collections import defaultdict
import contextlib
import csv
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import socket
import statistics
import subprocess
import time

HERE = Path(__file__).resolve().parent
BENCH = HERE.parent
DEFAULT_PACK = Path.home() / "c2-repro-inputs/datasets/generated-paper-v3/historical-100m-rle.pack"
PACK_HASH = "fd9a3d927206ec4017d9ec51350ea828172452711c3958bb9fc244406b34ac44"
MODES = {"Page": "AUTO", "SegmentAll": "SEGMENT_AEAD_ALL", "Fixed": "SEGMENT_AEAD_SELECTIVE"}
METRICS = ("bytes_read", "ciphertext_bytes_authenticated", "aad_bytes_authenticated",
           "outer_decompressed_bytes", "segments_selected", "segments_considered",
           "payload_aead_success_count", "directory_aead_success_count", "authentication_tag_count",
           "directory_aead_cache_hit_count", "payload_ciphertext_bytes_authenticated",
           "payload_aad_bytes_authenticated", "directory_ciphertext_bytes_authenticated",
           "directory_aad_bytes_authenticated", "index_authentication_success_count", "server_execution_ns")


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def save(path, data):
    path.write_text(json.dumps(data, indent=2) + "\n")


def invoke(command, log, **kwargs):
    with log.open("a") as stream:
        subprocess.run(command, stdout=stream, stderr=subprocess.STDOUT, check=True, **kwargs)


def reuse_layouts(previous, out, plain):
    """LOAD assigns new resident names. Pair by the full plaintext file digest."""
    manifest = json.loads((previous / "files.json").read_text())
    by_digest = defaultdict(list)
    for path, checksum in manifest["plain"].items():
        by_digest[checksum].append(path)
    for path, checksum in plain.items():
        if not by_digest[checksum]:
            raise ValueError(f"No matching plaintext in previous run for {path}")
        old = Path(by_digest[checksum].pop())
        if old.is_absolute() or ".." in old.parts:
            raise ValueError(f"Invalid resident path {old}")
        for layout in ("page", "segmented"):
            source = previous / layout / old
            target = out / layout / path
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, target)
            if digest(target) != manifest[layout][str(old)]:
                raise ValueError(f"Protected file differs from previous manifest: {source}")
    if any(by_digest.values()):
        raise ValueError("Previous run contains extra plaintext files")


def configure(dist, runtime, base_port):
    runtime.mkdir()
    for name in ("conf", "sbin"):
        shutil.copytree(dist / name, runtime / name)
    (runtime / "lib").symlink_to(dist / "lib", target_is_directory=True)
    names = ("cn_internal_port", "cn_consensus_port", "dn_rpc_port", "dn_internal_port",
             "dn_mpp_data_exchange_port", "dn_schema_region_consensus_port",
             "dn_data_region_consensus_port")
    props = {key: base_port + i for i, key in enumerate(names)}
    with contextlib.ExitStack() as probes:
        for port in props.values():
            sock = probes.enter_context(socket.socket())
            # Match the servers' restart semantics after the previous instance closes.
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.bind(("127.0.0.1", port))
                sock.listen(1)
            except OSError as exc:
                raise OSError(exc.errno, f"Cannot listen on 127.0.0.1:{port}: {exc.strerror}") from exc
    props.update({"cn_internal_address": "127.0.0.1", "dn_internal_address": "127.0.0.1",
                  "dn_rpc_address": "127.0.0.1", "cn_seed_config_node": f"127.0.0.1:{base_port}",
                  "dn_seed_config_node": f"127.0.0.1:{base_port}", "cluster_name": "Qt4Experiment",
                  "enable_seq_space_compaction": "false", "enable_unseq_space_compaction": "false",
                  "enable_cross_space_compaction": "false", "disk_space_warning_threshold": "0.005"})
    for key in ("config_node", "data_region", "schema_region"):
        props[key + "_consensus_protocol_class"] = "org.apache.iotdb.consensus.simple.SimpleConsensus"
    config = runtime / "conf/iotdb-system.properties"
    lines = [line for line in config.read_text().splitlines() if line.partition("=")[0].strip() not in props]
    lines.extend(f"{key}={value}" for key, value in props.items())
    config.write_text("\n".join(lines) + "\n")
    return props["dn_rpc_port"]


@contextlib.contextmanager
def cluster(runtime, port, job, mode, env, java_options="", memory="2G", halt_datanode=False, telemetry=True):
    env = dict(env, IOTDB_HOME=str(runtime), IOTDB_CONF=str(runtime / "conf"),
               IOTDB_AUTHENTICATED_TSFILE_QUERY_MODE=MODES.get(mode, "AUTO"),
               IOTDB_CONFIDENTIAL_QUERY_TELEMETRY_FILE=str(job / "telemetry.jsonl") if telemetry else "",
               IOTDB_CONFIDENTIAL_BENCHMARK_RUN_ID=job.parent.name,
               IOTDB_CONFIDENTIAL_VARIANT=mode, IOTDB_CONFIDENTIAL_LAYOUT=mode,
               JAVA_TOOL_OPTIONS=("-XX:ActiveProcessorCount=4 " + java_options).strip())
    processes = []
    try:
        for node, node_memory in (("confignode", "1G"), ("datanode", memory)):
            with (job / (node + ".log")).open("w") as stream:
                processes.append(subprocess.Popen(
                    ["bash", runtime / "sbin" / f"start-{node}.sh", "-f"], cwd=runtime,
                    env=dict(env, MEMORY_SIZE=node_memory), stdout=stream, stderr=subprocess.STDOUT,
                    start_new_session=True))
            if node == "confignode":
                time.sleep(2)
        deadline = time.monotonic() + 120
        cli = ["bash", runtime / "sbin/start-cli.sh", "-h", "127.0.0.1", "-p", str(port),
               "-u", "root", "-pw", "root", "-e", "SHOW CLUSTER"]
        while time.monotonic() < deadline:
            if any(p.poll() is not None for p in processes):
                raise RuntimeError(f"Node exited during startup. See {job}")
            check = subprocess.run(cli, cwd=runtime, env=env, capture_output=True, timeout=20)
            if check.returncode == 0 and check.stdout.count(b"Running") >= 2:
                break
            time.sleep(1)
        else:
            raise TimeoutError(f"Cluster did not become ready. See {job}")
        yield
        if halt_datanode:
            # Only the foreground DataNode created in this private process group.
            datanode=processes[-1]
            os.killpg(datanode.pid, signal.SIGKILL)
            datanode.wait(40)
    finally:
        forced_shutdown = False
        for proc in reversed(processes):
            if proc.poll() is None:
                os.killpg(proc.pid, signal.SIGTERM)
                try:
                    proc.wait(40)
                except subprocess.TimeoutExpired:
                    os.killpg(proc.pid, signal.SIGKILL)
                    proc.wait()
                    forced_shutdown = True
        if forced_shutdown:
            raise RuntimeError(f"Node failed graceful shutdown. See {job}")


def collect(job, mode, cases, measured, warmups, require_payload=True):
    client = job / "client"
    with (client / "measurements.csv").open() as f:
        samples = list(csv.DictReader(f))
    with (client / "correctness.csv").open() as f:
        hashes = {r["query_id"]: r["result_sha256"] for r in csv.DictReader(f)}
    telemetry = [json.loads(s) for s in (job / "telemetry.jsonl").read_text().splitlines()]
    result = []
    for name, hits, sql in cases:
        fingerprint = hashlib.sha256(sql.strip().lower().encode()).hexdigest()
        rows = [r for r in samples if r["query_id"] == name]
        server = [r for r in telemetry if r["query_fingerprint"] == fingerprint]
        # Independent oracle, JDBC correctness, warm-ups, then timed runs.
        if len(server) != 2 + warmups + measured or len(rows) != measured:
            raise ValueError(f"{mode}/{name}: unexpected sample counts {len(server)}, {len(rows)}")
        for r in server:
            if (r["variant"] != mode or r["query_status"] != "SUCCESS" or r["aead_failure_count"]
                    or r["index_authentication_failure_count"]):
                raise ValueError(f"{mode}/{name}: failed query or authentication")
            if require_payload and r["payload_aead_success_count"] <= 0:
                raise ValueError(f"{mode}/{name}: query did not open protected payloads")
            if mode == "SegmentAll" and r["segments_considered"] != r["segments_selected"]:
                raise ValueError(f"{name}: SegmentAll unexpectedly pruned a segment")
        if any(int(r["row_count"]) != hits or r["result_sha256"] != hashes[name] for r in rows):
            raise ValueError(f"{mode}/{name}: measured result differs from correctness pass")
        record = {"variant": mode, "query": name, "rows": hits, "result_sha256": hashes[name],
                  "client_ms": statistics.mean(int(r["client_latency_ns"]) / 1e6 for r in rows)}
        for field in METRICS:
            record[field] = statistics.mean(r[field] for r in server[-measured:])
        # TsFile counters exclude the 16-byte GCM tag from ciphertext length.
        for kind in ("payload", "directory"):
            record[kind + "_aead_bytes"] = (record[kind + "_ciphertext_bytes_authenticated"]
                                            + record[kind + "_aad_bytes_authenticated"]
                                            + 16 * record[kind + "_aead_success_count"])
        record["page_container_aead_bytes"] = record["payload_aead_bytes"] + record["directory_aead_bytes"]
        result.append(record)
    return result


def write_qt4_cases(casefile, formal):
    cases = []
    windows = []

    def add_case(name, device, hits, first, length):
        begin = 1000000000003 + ((50000000 if formal else 0) + first) * 1000
        end = begin + length * 1000
        series, predicate = ("formal", device) if formal else (device, "v1")
        sql = (f"SELECT v2, v3, v4 FROM root.qt4.{series} WHERE time >= {begin} "
               f"AND time < {end} AND {predicate} > 0")
        cases.append((name, hits, sql))
        windows.append(f"{name}\t{hits}\t{sql}\t{device}\t{first}\t{length}\n")

    for hits in (100, 1000, 10000, 50000, 100000):
        for shape in ("clustered", "dispersed"):
            name = f"{shape}_{hits}"
            add_case(name, name, hits, 0, 100000)
    add_case("time_control_512", "clustered_100000", 512, 3127, 512)
    casefile.write_text("".join(windows))
    return cases


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--distribution", required=True, type=Path)
    parser.add_argument("--pack", type=Path, default=DEFAULT_PACK)
    parser.add_argument("--formal-data", type=Path, help="Verified 100M-row FormalQt4Data output")
    parser.add_argument("--reuse-layouts", type=Path, help="Previous run with matching plaintext and sealed files")
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--base-port", type=int, default=18730)
    counts = parser.add_mutually_exclusive_group()
    counts.add_argument("--suite-counts", action="store_true", help="5 warm-ups and 15 measurements")
    parser.add_argument("--diagnostic-distribution", type=Path, help="Patched suite runtime used only for the separate diagnostic pass")
    parser.add_argument("--timeout", type=int, default=0, help="JDBC timeout in seconds (0 uses the driver default)")
    parser.add_argument("--probe", type=Path, help="Suite diagnostics Java agent")
    parser.add_argument("--force-payload", action="store_true", help="Use AVG(v+1) to exercise payloads even over the full domain")
    counts.add_argument("--paper-counts", action="store_true", help="50 warm-ups and 150 measurements per cell")
    parser.add_argument("--qt1", choices=("all", "ranges", "full"), help="Run the five-column AVG workload")
    args = parser.parse_args()
    if bool(args.probe) != bool(args.diagnostic_distribution) or args.timeout < 0:
        parser.error("--probe and --diagnostic-distribution must be used together; timeout must be nonnegative")
    if args.qt1 and not args.formal_data:
        parser.error("--qt1 requires --formal-data")
    dist, out = args.distribution.resolve(), args.output.resolve()
    if ((not args.formal_data and digest(args.pack) != PACK_HASH)
            or not (dist / "sbin/start-datanode.sh").is_file()):
        parser.error("Expected the frozen RLE template and a built IoTDB distribution")
    out.mkdir(parents=True, exist_ok=False)
    warmups, measured = (50, 150) if args.paper_counts else (5, 15) if args.suite_counts else (1, 2)
    runtime = out / "runtime"
    port = configure(dist, runtime, args.base_port)
    jdbc = f"jdbc:iotdb://127.0.0.1:{port}/"
    classes = out / "classes"
    classes.mkdir()
    cp = os.pathsep.join([str(classes), str(dist / "lib/*")])
    invoke(["javac", "-cp", cp, "-d", classes, HERE / "Qt4Fixture.java", HERE / "FormalQt4Data.java", HERE / "Qt1Fixture.java",
            BENCH / "persistent-jdbc/src/org/apache/iotdb/benchmark/confidential/PersistentJdbcBenchmark.java"],
           out / "prepare.log")
    java = ["java", *([f"-Dpaper.query.timeout.seconds={args.timeout}"] if args.timeout else []), "-XX:ActiveProcessorCount=4", "-Xmx512m", "-cp", cp]
    fixture = java + ["Qt4Fixture"]
    casefile = out / "cases.tsv"
    catalog = out / "queries.json"
    cases = [] if args.qt1 else write_qt4_cases(casefile, args.formal_data)
    profile = "formal_20_5_15_mean" if args.suite_counts else "paper_v3_50_150" if args.paper_counts else ("qt1_smoke_1_2" if args.qt1 else "qt4_smoke_1_2")
    save(out / "protocol.json", {"protocol_id": profile, "warmups": warmups, "measurements": measured,
         "workload": "QT1" if args.qt1 else "QT4", "qt1_scope": args.qt1, "force_payload": args.force_payload,
         "qt1_fixture_sha256": digest(HERE / "Qt1Fixture.java"),
         "source_commit": subprocess.check_output(["git", "-C", HERE, "rev-parse", "HEAD"], text=True).strip(),
         "driver_sha256": digest(Path(__file__)), "fixture_sha256": digest(HERE / "Qt4Fixture.java"),
         "formal_generator_sha256": digest(HERE / "FormalQt4Data.java"),
         "reused_files_manifest_sha256": digest(args.reuse_layouts / "files.json") if args.reuse_layouts else None,
         "input_sha256": digest(args.formal_data / "manifest.tsv") if args.formal_data else PACK_HASH,
         "rows_per_device": 100000000 if args.formal_data else 100000, "codec": "FLOAT/RLE/LZ4",
         "fixed_segment_target": 1024, "page_max_positions": 8192, "java": subprocess.run(
             ["java", "-version"], capture_output=True, text=True).stderr,
         "jars": {p.name: digest(p) for p in sorted((dist / "lib").glob("*.jar"))}})
    inputs = out / "inputs"
    inputs.mkdir()
    if args.formal_data:
        with (args.formal_data / "manifest.tsv").open() as manifest:
            count = 0
            for record in csv.DictReader(manifest, delimiter="\t"):
                name = Path(record["file"])
                if name.parent != Path("inputs") or int(record["first_row"]) != count:
                    raise ValueError(f"Unexpected shard {name}")
                copy = inputs / name.name
                shutil.copyfile(args.formal_data / name, copy)
                if digest(copy) != record["sha256"]:
                    raise ValueError(f"Changed shard {name}")
                count += int(record["rows"])
            if count != 100000000:
                raise ValueError(f"Incomplete formal dataset: {count} rows")
        verify = fixture + ["verify-formal", args.formal_data / "inputs/part-50000000.tsfile", casefile, jdbc]
    else:
        invoke(fixture + ["write", args.pack, casefile, inputs], out / "prepare.log")
        verify = fixture + ["verify", args.pack, casefile, jdbc]
    prepare = out / "prepare"
    prepare.mkdir()
    env = {k: v for k, v in os.environ.items() if not k.startswith(("IOTDB_", "CONFIGNODE_", "TSFILE_"))}
    keyfile = out / "experiment.key"
    with open(keyfile, "x", opener=lambda path, flags: os.open(path, flags, 0o600)) as f:
        key = ((args.reuse_layouts / "experiment.key").read_text().strip()
               if args.reuse_layouts else secrets.token_hex(32))
        if len(key) != 64 or len(bytes.fromhex(key)) != 32:
            raise ValueError("Invalid experiment key")
        f.write(key + "\n")
    env["IOTDB_AUTHENTICATED_TSFILE_MASTER_KEY_HEX"] = key
    data = runtime / "data/datanode/data"
    with cluster(runtime, port, prepare, "Plain", env):
        invoke(fixture + ["load", jdbc, inputs] + (["formal"] if args.formal_data else []), prepare / "load.log")
        if args.qt1:
            qt1 = java + ["Qt1Fixture"]
            invoke(qt1 + ["prepare", data, out, args.qt1] + (["payload"] if args.force_payload else []), prepare / "windows.log")
            cases = [(fields[0], int(fields[1]), fields[2])
                     for fields in csv.reader(casefile.read_text().splitlines(), delimiter="\t")]
            verify = qt1 + ["verify", casefile, jdbc]
        invoke(verify, prepare / "oracle.log")
    save(catalog, {"real_queries": [], "synthetic_queries": [{"id": n, "sql": s} for n, _, s in cases]})
    resident = sorted(p.relative_to(data) for p in data.rglob("*.tsfile"))
    if not resident or any("root.qt4" not in p.parts for p in resident):
        raise ValueError("Unexpected resident TsFile set in private runtime")
    manifests = {"plain": {str(p): digest(data / p) for p in resident}}
    if args.reuse_layouts:
        reuse_layouts(args.reuse_layouts, out, manifests["plain"])
    else:
        invoke(fixture + ["seal", data, out / "page", out / "segmented"], out / "prepare.log", env=env)
    for layout in ("page", "segmented"):
        manifests[layout] = {str(p): digest(out / layout / p) for p in resident}
    if args.formal_data:
        candidate_sha = digest(args.formal_data / "inputs/part-50000000.tsfile")
        if candidate_sha not in manifests["plain"].values():
            raise ValueError("LOAD rewrote the frozen QT4 candidate window")
    save(out / "files.json", manifests)
    results = []
    for mode in MODES:
        job = out / mode
        job.mkdir()
        layout = "page" if mode == "Page" else "segmented"
        for path in resident:
            # LOAD may hard-link a source file. Replace the private directory entry atomically.
            tmp = (data / path).with_suffix(".installing")
            shutil.copyfile(out / layout / path, tmp)
            tmp.replace(data / path)
        config = {"query_catalog": str(catalog), "reference_variant": mode,
                  "measurement": {"phase": "formal" if args.suite_counts else "validation", "protocol_id": profile, "warmups": warmups,
                                  "measurements": measured, "seed": 20261204},
                  "variants": [{"id": mode, "layout": layout, "jdbc_url": jdbc,
                                "username": "root", "password": "root"}]}
        save(job / "config.json", config)
        with cluster(runtime, port, job, mode, env):
            invoke(verify, job / "oracle.log")
            invoke(java + ["org.apache.iotdb.benchmark.confidential.PersistentJdbcBenchmark",
                           "--config", job / "config.json", "--output-dir", job / "client"], job / "client.log")
        if args.diagnostic_distribution:
            diag = job / "diagnostic"
            diag.mkdir()
            diagnostic = dict(config, measurement={"phase":"diagnostic", "protocol_id":"components",
                              "warmups":0, "measurements":1, "seed":20261204})
            save(diag / "config.json", diagnostic)
            link = runtime / "lib"
            link.unlink()
            link.symlink_to(args.diagnostic_distribution.resolve() / "lib")
            try:
                with cluster(runtime, port, diag, mode, env, java_options=f"-javaagent:{args.probe.resolve()}"):
                    invoke(java + ["org.apache.iotdb.benchmark.confidential.PersistentJdbcBenchmark",
                                   "--config",diag / "config.json","--output-dir",diag / "client"],diag / "client.log")
            finally:
                link.unlink()
                link.symlink_to(dist / "lib")
        actual = {str(p.relative_to(data)): digest(p) for p in data.rglob("*.tsfile")}
        if actual != manifests[layout]:
            raise ValueError(f"{mode}: storage changed")
        results.extend(collect(job, mode, cases, measured, warmups, require_payload=bool(args.force_payload or not args.qt1)))
    baseline = {r["query"]: r for r in results if r["variant"] == "Page"}
    for r in results:
        page = baseline[r["query"]]
        if r["result_sha256"] != page["result_sha256"]:
            raise ValueError(f"{r['variant']}/{r['query']}: results differ across layouts")
        r["page_container_aead_ratio"] = (r["page_container_aead_bytes"] / page["page_container_aead_bytes"]
                                           if page["page_container_aead_bytes"] else None)
    with (out / "summary.csv").open("x") as stream:
        writer = csv.DictWriter(stream, fieldnames=results[0])
        writer.writeheader()
        writer.writerows(results)
    print(f"PASS: {len(results)} cells; {out / 'summary.csv'}")


if __name__ == "__main__":
    main()
