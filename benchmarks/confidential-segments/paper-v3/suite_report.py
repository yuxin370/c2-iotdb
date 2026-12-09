"""Validate newly measured samples and export figure/table CSVs without accessing a database."""
from collections import Counter, defaultdict
from dataclasses import replace
import csv
import hashlib
import json
import math
from pathlib import Path
import statistics
import tempfile

from workloads import HC_PROFILES, jobs


def read_csv(path):
    with path.open(newline="") as stream:
        return list(csv.DictReader(stream))


def jsonl(path):
    with path.open() as stream:
        return [json.loads(s) for s in stream if s.strip()]


def write(path, rows):
    if not rows:
        raise ValueError(f"No data for {path.name}")
    with path.open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(dict.fromkeys(k for r in rows for k in r)))
        writer.writeheader()
        writer.writerows(rows)


def fingerprint(sql):
    return hashlib.sha256(" ".join(sql.strip().lower().split()).encode()).hexdigest()


def equivalent(a, b):
    if a["rows"] != b["rows"]:
        return False
    if a["sha256"] == b["sha256"]:
        return True
    if "values" not in a or "values" not in b:
        return False
    for ra, rb in zip(a["values"], b["values"], strict=True):
        if len(ra) != len(rb):
            return False
        for x, y in zip(ra, rb):
            if x == y:
                continue
            try:
                if not math.isclose(float(x), float(y), rel_tol=1e-7, abs_tol=1e-8):
                    return False
            except (ValueError, TypeError):
                return False
    return True


def timing(samples):
    good = [s["ns"] / 1e6 for s in samples if s["status"] == "ok"]
    if any(s["status"] not in {"ok", "timeout"} for s in samples):
        raise ValueError("Unexpected status")
    result = {"attempts": len(samples), "timeouts": len(samples) - len(good),
              "status": "timeout" if len(good) < len(samples) else "ok" if samples else "not_measured"}
    if samples and len(good) == len(samples):
        result.update(mean_ms=statistics.mean(good), p95_ms=sorted(good)[math.ceil(.95 * len(good)) - 1],
                      sd_ms=statistics.stdev(good) if len(good) > 1 else None)
    return result


def check_timeout_budget(records, counts):
    """Validate early stops against real attempts, including earlier execution phases."""
    for s in records:
        k = s["query"]
        if s["status"] == "skipped_timeout":
            if counts[k] < 3 or s.get("timeout_count") != counts[k] or "ns" in s:
                raise ValueError("Invalid timeout skip")
            continue
        if s["status"] not in {"ok", "timeout"}:
            raise ValueError("Unexpected status")
        if "timeout_count" in s and counts[k] >= 3:
            raise ValueError("Query executed after three timeouts")
        counts[k] += s["status"] == "timeout"
        if "timeout_count" in s and (s["timeout_count"] != counts[k]
                or s.get("timeout_limit_reached") != (counts[k] >= 3)):
            raise ValueError("Invalid timeout count")


def validate_phases(group, phases, allow_skip=False):
    if allow_skip and len(group) == 1 and group[0]["status"] == "skipped_timeout":
        return
    actual = [s["phase"] for s in group]
    if actual == phases:
        return
    if (group and len(group) < len(phases) and actual == phases[:len(group)]
            and group[-1]["status"] == "timeout" and group[-1].get("timeout_limit_reached")):
        return
    raise ValueError("Invalid phase counts")


def counters(r):
    if r.get("paper_probe_version") != 1 or r.get("paper_overlapping_queries", 0):
        raise ValueError("Diagnostics missing or multiple SQL queries overlapped")
    v = {k: r.get(k, 0) for k in ("bytes_read", "segments_selected", "segments_considered", "payload_aead_success_count",
                                  "directory_aead_success_count", "paper_storage_bytes", "paper_storage_read_ns", "paper_metadata_ns", "paper_selection_ns",
                                  "paper_payload_open_ns", "paper_column_adaptation_ns", "paper_outer_decompression_ns", "paper_chunk_reader_ns",
                                  "paper_series_scan_ns", "paper_operator_ns", "paper_unique_value_column_bytes", "paper_data_encoded_bytes",
                                  "paper_dependency_encoded_bytes", "paper_data_authenticated_bytes", "paper_dependency_authenticated_bytes",
                                  "direct_operator_count", "partial_operator_count", "scalar_fallback_count", "materialized_operator_count",
                                  "paper_phase_chunk_reader_ns", "paper_phase_series_scan_ns", "paper_phase_operator_ns",
                                  "paper_cursor_lookups", "paper_cursor_traversal_steps", "server_execution_ns", "paper_metadata_hash_bytes", "paper_metadata_crypto_bytes")}
    v["outer_decompressed_bytes"] = r["outer_decompressed_bytes"] + r.get("paper_outer_frame_bytes", 0)
    v["metadata_authenticated_bytes"] = (r["directory_ciphertext_bytes_authenticated"] + r["directory_aad_bytes_authenticated"]
                        + 16 * r["directory_aead_success_count"] + v["paper_metadata_hash_bytes"] + v["paper_metadata_crypto_bytes"])
    v["payload_authenticated_bytes"] = (r["payload_ciphertext_bytes_authenticated"] + r["payload_aad_bytes_authenticated"]
                        + 16 * r["payload_aead_success_count"])
    v["authenticated_bytes"] = v["payload_authenticated_bytes"] + v["metadata_authenticated_bytes"]
    v["encoded_bytes_after_closure"] = v["paper_data_encoded_bytes"] + v["paper_dependency_encoded_bytes"]
    if r["aead_failure_count"] or r["index_authentication_failure_count"]:
        raise ValueError("Authentication error")
    return v


def regular(root, j, tables, folder=None, *, warmups=5, measurements=15):
    directory = folder or root / j.name
    if (directory / "blocks").is_dir():
        order = json.loads((directory / "run-order.json").read_text())
        if order != list(HC_PROFILES) + list(reversed(HC_PROFILES)):
            raise ValueError("Unexpected HC block order")
        references, measured, block_status = {}, defaultdict(list), defaultdict(list)
        source_files = None
        for index, profile in enumerate(order):
            block = directory / "blocks" / str(index)
            block_tables = defaultdict(list)
            regular(root, replace(j, layouts={profile: j.layouts[profile]}), block_tables, block,
                    warmups=warmups, measurements=measurements)
            for row in block_tables["hc"]:
                tables["hc-blocks"].append(dict(row, block=index))
                block_status[profile, row["query"]].append(row["status"])
            files = Counter(json.loads((block / profile / "files.json").read_text())["source"].values())
            if source_files is not None and files != source_files:
                raise ValueError("HC blocks loaded different plaintext files")
            source_files = files
            for sample in jsonl(block / profile / "samples.jsonl"):
                if sample["status"] == "ok":
                    ref = references.setdefault(sample["query"], sample)
                    if not equivalent(ref, sample):
                        raise ValueError("Different query results across HC blocks")
                if sample["phase"] == "measured":
                    measured[profile, sample["query"]].append(sample)
        for (profile, query), statuses in block_status.items():
            stats = timing(measured[profile, query])
            if any(status != "ok" for status in statuses):
                stats = {k: v for k, v in stats.items() if k not in ("mean_ms", "p95_ms", "sd_ms")}
                stats["status"] = "timeout"
            tables["hc"].append(dict(job=j.name, layout=profile, query=query, blocks=2,
                                     rows_in_corpus=j.rows or None, repetition_pct=j.repeat if j.rows else None,
                                     **stats))
        return
    refs = {}
    ref_layout = {}
    if "Page" in j.layouts and "IoTDB-Page" in j.layouts:
        d = folder or root / j.name
        a = json.loads((d / "Page/files.json").read_text())
        b = json.loads((d / "IoTDB-Page/files.json").read_text())
        for key in ("source", "installed"):
            if Counter(a[key].values()) != Counter(b[key].values()):
                raise ValueError(f"Different real-data page baselines: {j.name}")
    for profile in sorted(j.layouts, key=lambda p: (p != "IoTDB", p != "Plain", p)):
        entries = j.layouts[profile]
        d = (folder or root / j.name) / profile
        sizes = json.loads((d / "storage.json").read_text())
        units = []
        filemeta = 0
        if (d / "files.log").exists():
            for line in (d / "files.log").read_text().splitlines():
                if line.startswith("FILE\t"):
                    filemeta += int(line.split("\t")[3])
                if line.startswith("UNIT\t"):
                    kind, positions, cipher, count = line.split("\t")[2].split(",")
                    units.append({"job": j.name, "layout": profile, "kind": kind, "logical_positions": int(positions),
                                  "ciphertext_bytes": int(cipher), "count": int(count)})
        base = {"job": j.name, "layout": profile, "rows_in_corpus": j.rows or None, "repetition_pct": j.repeat if j.rows else None}
        storage = {"tsfile_bytes": sizes.get(".tsfile", 0), "required_sidecar_bytes": sum(sizes.values()) - sizes.get(".tsfile", 0),
                   "total_bytes": sum(sizes.values()), "embedded_auth_metadata_bytes": filemeta}
        if j.dataset in ("WF", "AMPds", "SG", "LR", "CM") and not j.name.startswith("hc-"):
            if profile in ("Plain", "Uncompressed", "Light"):
                tables["fig16a"].append(dict(base, **storage))
            if profile in ("Plain", "Page", "SmallPage", "Adaptive"):
                tables["fig16b"].append(dict(base, **storage))
        if not entries:
            continue
        samples = jsonl(d / "samples.jsonl")
        timeout_counts = Counter()
        if (d / "prior-samples.jsonl").is_file():
            check_timeout_budget(jsonl(d / "prior-samples.jsonl"), timeout_counts)
        prior_timeouts = timeout_counts.copy()
        check_timeout_budget(samples, timeout_counts)
        mixed = defaultdict(list)
        if (d / "mixed.jsonl").exists():
            mixed_samples = jsonl(d / "mixed.jsonl")
            check_timeout_budget(mixed_samples, timeout_counts)
            for s in mixed_samples:
                mixed[s["query"]].append(s)
            for k in dict.fromkeys(k for f, k in entries if f == "fig8"):
                validate_phases(mixed[k], ["warmup"] * warmups + ["measured"] * measurements, allow_skip=True)
        mixed_complete = bool(mixed) and all(
            len(batch) == warmups + measurements and all(s["status"] == "ok" for s in batch) for batch in mixed.values())
        diagnostics = {}
        diagnostic_responses = defaultdict(list)
        for diag in sorted(d.glob("diagnostic-*")):
            telemetry = defaultdict(list)
            responses = {p: jsonl(diag / (p + ".jsonl")) for p in ("first", "subsequent")}
            executed = any(s["status"] != "skipped_timeout" for batch in responses.values() for s in batch)
            for record in jsonl(diag / "telemetry.jsonl") if executed else []:
                telemetry[record["query_fingerprint"]].append(record)
            for phase in ("first", "subsequent"):
                check_timeout_budget(responses[phase], timeout_counts)
                for s in responses[phase]:
                    k = s["query"]
                    q = fingerprint(j.queries[k])
                    records = telemetry[q]
                    if s["status"] in {"timeout", "skipped_timeout"}:
                        if s["status"] == "timeout" and records and records[0]["query_status"] != "SUCCESS":
                            records.pop(0)
                        diagnostics[phase, k] = {}
                        continue
                    if not records:
                        raise ValueError(f"Missing telemetry {j.name}/{profile}/{k}")
                    r = records.pop(0)
                    expected = (profile not in ("IoTDB", "IoTDB-NoLate", "IoTDB-Page", "Uncompressed") and not profile.startswith("IoTDB-SmallPage"), profile not in ("NoLate", "IoTDB-NoLate"), profile != "NoHint")
                    actual = tuple(r[k] for k in ("compressed_domain_execution_enabled", "late_decompression_enabled", "hint_index_enabled"))
                    if actual != expected or r["query_status"] != "SUCCESS":
                        raise ValueError(f"Actual settings/status mismatch {d}/{k}")
                    diagnostics[phase, k] = counters(r)
                    diagnostic_responses[k].append(s)
        memory = None
        if ("table5", "variance") in entries:
            mem = d / "memory-profile"
            responses = jsonl(mem / "samples.jsonl")
            check_timeout_budget(responses, timeout_counts)
            if len(responses) != 1:
                raise ValueError("Missing memory workload")
            if responses[0]["status"] == "ok":
                traces = [r for r in jsonl(mem / "telemetry.jsonl") if r["query_fingerprint"] == fingerprint(j.queries["variance"])]
                if len(traces) != 1:
                    raise ValueError("Missing memory trace")
                memory = counters(traces[0])["paper_unique_value_column_bytes"]
                if not memory:
                    raise ValueError(f"No value columns measured: {d}")
        nonselective = {}
        if (d / "all-policy").is_dir():
            extra = d / "all-policy"
            logs = defaultdict(list)
            extra_samples = {p: jsonl(extra / (p + ".jsonl")) for p in ("first", "subsequent")}
            for batch in extra_samples.values():
                check_timeout_budget(batch, timeout_counts)
            executed = any(s["status"] != "skipped_timeout" for batch in extra_samples.values() for s in batch)
            for r in jsonl(extra / "telemetry.jsonl") if executed else []:
                logs[r["query_fingerprint"]].append(r)
            for s in jsonl(extra / "subsequent.jsonl"):
                k = s["query"]
                batch = logs[fingerprint(j.queries[k])]
                if s["status"] == "ok":
                    if len(batch) != 2 or batch[-1]["variant"] != "SegmentAll":
                        raise ValueError(f"Unpaired ALL read: {d}/{k}")
                    c = counters(batch[-1])
                    if c["segments_selected"] != c["segments_considered"]:
                        raise ValueError("ALL pruned a segment")
                    nonselective[k] = (s, c)
        for k in dict.fromkeys(k for _, k in entries):
            group = [s for s in samples if s["query"] == k]
            validate_phases(group, ["correctness"] + ["warmup"] * warmups + ["measured"] * measurements, allow_skip=True)
            for s in group:
                if s["status"] == "ok":
                    ref = refs.setdefault(k, s)
                    ref_layout.setdefault(k, profile)
                    if not equivalent(ref, s):
                        raise ValueError(f"Different query results: {d}/{k}")
            measured = [s for s in group if s["phase"] == "measured"]
            stats = timing(measured)
            stats.update(total_attempts=sum(s["status"] != "skipped_timeout" for s in group),
                         total_timeouts=sum(s["status"] == "timeout" for s in group),
                         prior_timeouts=prior_timeouts[k],
                         early_stopped=bool(group[-1].get("timeout_limit_reached")) or group[-1]["status"] == "skipped_timeout")
            if stats["early_stopped"]:
                stats["status"] = "timeout"
            if k in refs and any(not equivalent(refs[k], s) for s in diagnostic_responses[k]):
                raise ValueError(f"Diagnostic result changed: {d}/{k}")
            if k in refs and profile != ref_layout.get(k) and any(s["status"] == "ok" for s in group):
                tables["table8"].append({"group": "query", "case": j.name + "/" + profile + "/" + k,
                                              "failures": 0, "total": sum(s["status"] == "ok" for s in group)})
            for fig, q in entries:
                if q != k:
                    continue
                row = dict(base, query=k, **stats)
                if fig == "fig8":
                    batch = [r for r in mixed[k] if r["phase"] == "measured"]
                    if any(r["status"] == "ok" and not equivalent(refs.setdefault(k, r), r) for r in batch):
                        raise ValueError(f"Invalid mixed load results: {d}/{k}")
                    row.update(mixed_success_points=sum(r["points"] for r in batch if r["status"] == "ok"),
                               mixed_batch_seconds=sum(r["batch_ns"] for r in batch) / 1e9,
                               mixed_timeouts=sum(r["status"] == "timeout" for r in batch))
                    row["mixed_status"] = "ok" if mixed_complete else "timeout"
                    row["mixed_attempts"] = sum(r["status"] != "skipped_timeout" for r in mixed[k])
                    row["mixed_total_timeouts"] = sum(r["status"] == "timeout" for r in mixed[k])
                    row["throughput_points_s"] = (row["mixed_success_points"] / row["mixed_batch_seconds"]
                                                  if mixed_complete else None)
                elif fig == "fig10":
                    for phase in ("first", "subsequent"):
                        row.update({phase + "_" + key: value for key, value in diagnostics[phase, k].items()})
                elif fig in ("fig12a", "fig12b", "table5", "fig15", "sec6.4"):
                    row.update(diagnostics["subsequent", k])
                    if fig == "table5":
                        row["unique_value_column_bytes"] = memory
                    if fig == "fig15":
                        row.update(storage)
                        if k in nonselective and k in refs:
                            s, c = nonselective[k]
                            if not equivalent(refs[k], s):
                                raise ValueError(f"ALL result differs: {d}/{k}")
                            if "payload_authenticated_bytes" in row:
                                row["all_policy_extra_payload_bytes"] = c["payload_authenticated_bytes"] - row["payload_authenticated_bytes"]
                                row["all_policy_extra_units"] = c["payload_aead_success_count"] - row["payload_aead_success_count"]
                tables[fig].append(row)
        if units and j.dataset == "encoding":
            tables["fig15-units"].extend(units)


def selective(root, j, tables, folder=None):
    d = (folder or root / j.name) / "raw"
    proto = json.loads((d / "protocol.json").read_text())
    if (proto["warmups"], proto["measurements"]) != (5, 15):
        raise ValueError(f"Wrong protocol {d}")
    sql = {q["id"]: q["sql"] for q in json.loads((d / "queries.json").read_text())["synthetic_queries"]}
    start = len(tables["fig13"])
    for mode in ("Page", "SegmentAll", "Fixed"):
        tele = defaultdict(list)
        for rec in jsonl(d / mode / "diagnostic/telemetry.jsonl"):
            tele[rec["query_fingerprint"]].append(rec)
        measured = read_csv(d / mode / "client/measurements.csv")
        for record in read_csv(d / "summary.csv"):
            if record["variant"] != mode:
                continue
            q = record["query"]
            events = tele[fingerprint(sql[q])]
            if len(events) != 2:
                raise ValueError(f"Missing telemetry {d}/{q}")
            observed = [counters(events[-1])]
            raw = [s for s in measured if s["query_id"] == q]
            if len(raw) != 15:
                raise ValueError("Missing query samples")
            latency = [int(s["client_latency_ns"]) / 1e6 for s in raw]
            row = {"job": j.name, "query": q, "layout": mode, "mean_ms": statistics.mean(latency),
                   "fetch_consume_ms": statistics.mean(int(s["client_fetch_consume_ns"]) / 1e6 for s in raw),
                   "p95_ms": sorted(latency)[-1], "sd_ms": statistics.stdev(latency),
                   **{k: statistics.mean(r[k] for r in observed) for k in observed[0]}}
            if not row["payload_aead_success_count"]:
                raise ValueError("Controlled query bypassed payloads")
            diag_results = read_csv(d / mode / "diagnostic/client/measurements.csv")
            if [x["result_sha256"] for x in diag_results if x["query_id"] == q] != [record["result_sha256"]]:
                raise ValueError(f"Diagnostic JDBC digest differs: {d}/{q}")
            hashes = {s["result_sha256"] for s in raw}
            if hashes != {record["result_sha256"]}:
                raise ValueError("Inconsistent JDBC result digest")
            tables["table8"].append({"group": "query", "case": j.name + "/" + mode + "/" + q, "failures": 0, "total": len(raw)})
            tables["fig13"].append(row)
            if j.name == "qt1" and q in ("p1_16_s1", "full"):
                tables["fig14"].append(row.copy())
    rows = tables["fig13"][start:]
    page = {r["query"]: r for r in rows if r["layout"] == "Page"}
    fixed = {r["query"]: r for r in rows if r["layout"] == "Fixed"}
    for r in rows:
        r["relative_authenticated_bytes"] = r["authenticated_bytes"] / page[r["query"]]["authenticated_bytes"]
        if r["layout"] == "SegmentAll":
            r["extra_payload_authenticated_vs_selective"] = r["payload_authenticated_bytes"] - fixed[r["query"]]["payload_authenticated_bytes"]


def summarize(root, selected_jobs=None):
    tables = defaultdict(list)
    protocol = json.loads((root / "execution.json").read_text())
    for j in jobs() if selected_jobs is None else selected_jobs:
        if not (root / j.name / "complete.json").is_file():
            raise ValueError(f"Incomplete run: {j.name}")
        if j.dataset == "formal":
            selective(root, j, tables)
        elif j.dataset == "maintenance":
            raw = read_csv(root / j.name / "maintenance.csv")
            tables["table7-samples"] = raw
            groups = defaultdict(list)
            for r in raw:
                groups[r["layout"], r["operation"]].append(r)
            if len(groups) != 19:
                raise ValueError("Incomplete maintenance matrix")
            for (mode, op), batch in groups.items():
                if Counter(r["phase"] for r in batch) != {"warmup": 5, "measured": 15}:
                    raise ValueError("Bad maintenance protocol")
                seconds = [float(r["seconds"]) for r in batch if r["phase"] == "measured"]
                mean = statistics.mean(seconds)
                tables["table7"].append({"layout": mode, "operation": op, "mean_s": mean, "p95_s": max(seconds),
                                             "sd_s": statistics.stdev(seconds), "write_points_s": int(batch[0]["points"]) / mean if op == "durable_write" else None})
        elif j.dataset == "faults":
            tables["table8"].extend(read_csv(root / j.name / "outcomes.csv"))
        else:
            regular(root, j, tables, warmups=protocol["warmups"], measurements=protocol["measurements"])
    for rows in [tables["fig16a"], tables["fig16b"]]:
        base = "Uncompressed" if rows is tables["fig16a"] else "Plain"
        baseline = {r["job"]: r for r in rows if r["layout"] == base}
        for r in rows:
            ref = baseline[r["job"]]
            r["compressed_savings_fraction"] = 1 - r["tsfile_bytes"] / ref["tsfile_bytes"]
            r["total_size_ratio"] = r["total_bytes"] / ref["total_bytes"]
            if base == "Plain":
                r["non_auth_file_delta_bytes"] = r["tsfile_bytes"] - ref["tsfile_bytes"] - r["embedded_auth_metadata_bytes"]
    for fig in ("fig7a", "fig7b", "fig9", "table4", "fig11", "fig12a", "sec6.4", "hc"):
        rows = tables[fig]
        baseline = {(r["job"], r["query"], r["layout"]): r.get("mean_ms") for r in rows}
        for r in rows:
            for profile in ("IoTDB-NoLate", "IoTDB", "NoLate", "Plain", "Uncompressed", "NoHint"):
                ref = baseline.get((r["job"], r["query"], profile))
                if ref and r.get("mean_ms"):
                    r["speedup_vs_" + profile] = ref / r["mean_ms"]
    base_memory = {r["job"]: r["unique_value_column_bytes"] for r in tables["table5"] if r["layout"] == "IoTDB"}
    for r in tables["table5"]:
        if base_memory[r["job"]] and r["unique_value_column_bytes"]:
            r["size_ratio"] = r["unique_value_column_bytes"] / base_memory[r["job"]]
    for fig, baseline in (("fig7a", "IoTDB"), ("fig7b", "Plain")):
        groups = defaultdict(list)
        for row in tables[fig]:
            groups[row["layout"]].append(row)
        for mode, group in groups.items():
            ratios = [r["speedup_vs_" + baseline] for r in group if "speedup_vs_" + baseline in r]
            tables["fig7-overall"].append({"panel": fig, "layout": mode, "reference": baseline,
                                         "comparable_queries": len(ratios), "requested_queries": len(group),
                                         "geomean_speedup": statistics.geometric_mean(ratios) if len(ratios) == len(group) else None,
                                         "mean_latency_reduction_pct": 100 * statistics.mean(1 - 1 / r for r in ratios) if len(ratios) == len(group) else None})
    security = defaultdict(lambda: [0, 0])
    for r in tables["table8"]:
        security[r["group"]][0] += int(r["failures"])
        security[r["group"]][1] += int(r["total"])
    tables["table8-summary"] = [{"metric": k, "failures": v[0], "total":v[1]} for k, v in security.items()]
    # Publish each complete export atomically; the original logs are never overwritten.
    dest = root / "tables"
    dest.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=dest) as t:
        temp = Path(t)
        for name, rows in tables.items():
            if rows:
                write(temp / (name + ".csv"), rows)
        for path in temp.iterdir():
            path.replace(dest / path.name)
    print(f"Exported {len(tables)} tables to {dest}")
