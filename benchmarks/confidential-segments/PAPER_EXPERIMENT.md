# Paper-aligned experiment runner

## Frozen final-campaign protocol (approved 2026-09-09)

For every complete SQL/parameter, system configuration, and dataset/range cell, the formal
Section 6 campaign executes 20 timed query runs in one persistent JDBC session. Runs 1--5 are
warm-ups and runs 6--20 are the 15 measured samples. The reported latency is their arithmetic
mean, i.e., the sum of the 15 measured end-to-end JDBC latencies divided by 15. JDBC timing ends
only after the complete result has been consumed, and measurements retain the operating-system
page cache. The campaign does not add restart trials or bootstrap intervals.

Correctness checks are separate from these 20 timed runs. A formal result is complete only when
its phase and protocol ID are formal, its query/configuration/data identity is the intended paper
cell, all five warm-ups and all 15 measured samples are present, and correctness passes. E0 remains
pilot evidence even when it happens to use the same counts. Historical runs retain their original
classification and are not mixed with the new formal summaries.

The machine-readable copy of this contract is `formal_protocol.json`. The historical runtime-budget
preflight under `results/paper-final-preflight-20260902-60f3cde/` remains non-paper evidence only.

`run_paper_experiment.py` is the historical cross-version runner for Q1–Q10 and QT1–QT3. It verifies the frozen
dataset manifest before contacting any server, compares every variant with the Uncompressed oracle
and every encoded variant with the CompressIoTDB reference,
runs a bounded noise preflight, estimates its legacy 50-warmup/150-measurement protocol, and enforces a
hard 90-minute wall-clock limit.

It must not be used to infer the net authenticated-encryption cost because it compares IoTDB
1.3.3 and 2.0.11 and launches a new CLI JVM for every sample. The causal 2.0.11 experiment uses
`run_persistent_jdbc_benchmark.sh`; its frozen contract and current evidence are documented in
`SAME_VERSION_P0.md`.

QT3 uses the repository's operational paper-style fixed-size sink,
`AVG(s_i + 1)` over the five filtered sensors. The manuscript leaves `EXP`, comparison operators,
and constants parameterized, while the original evaluation scripts wrap expressions in `AVG`.
This preserves the Expression→Filter→Aggregation workload without allowing terminal rendering of
up to 100 million rows to dominate the measured operator cost.

The variant configuration is JSON:

```json
{
  "reference_variant": "CompressIoTDB",
  "uncompressed_variant": "Uncompressed",
  "variants": [
    {
      "id": "CompressIoTDB",
      "cli": ["bash", "/path/to/iotdb/sbin/start-cli.sh"],
      "host": "127.0.0.1",
      "port": 6667,
      "username": "root",
      "password": "root",
      "storage_roots": ["/path/to/that/instance/data"]
    }
  ]
}
```

When an existing logically equivalent corpus uses different database names, a variant may declare
configuration-only path rewrites. This is intended for the original uncompressed assets such as
`root.air_plain` and `root.test_p_5`; it does not alter result values or physical files:

```json
"path_rewrites": {
  "root.air": "root.air_plain",
  "root.test_5": "root.test_p_5"
}
```

Add `IoTDB`, `Uncompressed`, and `Secure-Paper` entries in the same form.
`Secure-Selective` and `NoLate` are optional ablations and may be omitted. Servers and their fixed datasets must already
be ready; the runner never mutates, reloads,
decompresses, or recompresses experimental data. `storage_roots` are mandatory because storage
size and CPR are primary outputs. The four core variants are mandatory: `Uncompressed` is the
correctness and CPR oracle, while `CompressIoTDB` is the throughput reference. The runner snapshots
every storage root before timing and rejects the run if file size, modification time or membership
changes while queries execute.

## Runtime memory budget

Do not leave `MEMORY_SIZE` empty on this 2 TiB host: IoTDB then derives each JVM budget from host
memory, and four DataNodes can reserve nearly 1 TiB of heap each. The paper runtimes use absolute,
equal limits instead:

- DataNode: `MEMORY_SIZE=24G`, split by the launcher into 21 GiB heap and 3 GiB direct memory.
- ConfigNode: `MEMORY_SIZE=2G`, split into 1.5 GiB heap and 0.5 GiB direct memory.
- Four variants: at most 104 GiB of configured JVM heap/direct memory in total.

Apply, restart, and verify all four fixed runtimes with:

```bash
cd /home/tangyuxin/iotdb-homo/confidential-compressiotdb
./scripts/configure-paper-runtime-memory.sh restart
./scripts/configure-paper-runtime-memory.sh status
```

The preparation scripts stamp these limits into newly copied baseline and Secure-Paper runtimes.
If a larger corpus genuinely needs more memory, override the values explicitly and record them in
the experiment manifest, for example `CCDB_DATANODE_MEMORY_SIZE=32G`; do not return to host-memory
percentage sizing.

Q1–Q10 retain the default `1e-8` absolute and relative numeric tolerance. The frozen synthetic
generator writes four decimal places to both routes, but IoTDB FLOAT RLE stores values using
`float_precision=2`, whereas PLAIN/UNCOMPRESSED retains all four decimals. QT1–QT3 therefore
declare an oracle absolute tolerance of `0.005`, exactly the half-unit quantization bound. This
does not weaken the encoded implementations against each other: IoTDB and Secure-Paper are also
checked against CompressIoTDB using the separate peer tolerance recorded in the query contract.

## Preparing Secure-Paper files

Prepare the `Secure-Paper` corpus once with
`AuthenticatedTsFilePagePreservingConverter.convert(source, target, config)`, using a version-3 or
version-4 source and a configuration
whose segment layout is `FORCE_WHOLE_PAGE`. The converter accepts only a new target path and copies
the original compressed page bodies into authenticated page segments; it never decodes logical
values or decompresses/recompresses page payloads. It verifies the completed authenticated file
before publishing it with an atomic move.

The resulting corpus and its DataNode resource sidecars must be loaded before measurement and then
kept immutable. `Secure-Selective` remains a separate extension corpus produced by the selective
writer path and must not be reported as the paper-preserving physical layout.

Before any timing run, execute the same command with `--correctness-only`. This mode verifies the
manifest, compression snapshot, Q1–Q10/QT1–QT3 results, and storage immutability, but deliberately
skips noise checks, warmups, and timing measurements.

A later timing run may reuse that immutable evidence with `--correctness-evidence-dir`. The runner
revalidates the manifest, all 52 variant/query outcomes, and the current file counts and byte sizes
before accepting it; it does not treat an arbitrary earlier directory as a correctness pass. This
avoids spending another full correctness scan inside the 90-minute timing budget.

Run:

```bash
python3 benchmarks/confidential-segments/run_paper_experiment.py \
  --config /home/tangyuxin/iotdb-homo/confidential-compressiotdb/benchmarks/confidential-segments/variants.json \
  --data-root /mnt/nvme2/home/tangyuxin/ccdb-paper-workspace/datasets/baseline-compressed-paired-v2 \
  --output-dir /mnt/nvme2/home/tangyuxin/ccdb-paper-workspace/results/paper-run \
  --max-wall-seconds 5400 \
  --preflight-max-seconds 480 \
  --preflight-measurements 2 \
  --max-preflight-cv 0.30 \
  --short-warmups 2 \
  --short-measurements 10 \
  --correctness-evidence-dir /mnt/nvme2/home/tangyuxin/ccdb-paper-workspace/results/correctness-paper-paired-v5-20260825
```

This historical runner must not be used for the final campaign because it can adapt repetition
counts to a wall-clock budget and launches a separate CLI JVM for each sample. The final runner
must reject any count other than the frozen 20/5/15 protocol and retain every warm-up and measured
latency in execution order. A correctness mismatch stops timing while retaining the diagnostic
evidence.
