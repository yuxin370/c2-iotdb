# Paper-aligned short result (2026-08-25)

## Scope

- Variants: CompressIoTDB 1.3.3, IoTDB 1.3.3 compressed baseline, IoTDB 1.3.3 Uncompressed
  baseline, and the current Secure-Paper implementation on IoTDB 2.0.11.
- Queries: frozen Q1–Q10 and QT1–QT3 contract.
- Compressed data root: `/mnt/nvme2/home/tangyuxin/ccdb-paper-workspace/datasets/baseline-compressed-paired-v2`.
- Secure data root: `/mnt/nvme2/home/tangyuxin/ccdb-paper-workspace/datasets/secure-page-preserving-paired-v2`.
- Secure-Paper preserves existing compressed page bodies and adds authenticated page framing; it
  does not logically decode and re-encode the corpus.

## Gates and protocol

- Correctness: 52/52 variant/query cases passed. Q1–Q10 use the normal numeric tolerance. QT1–QT3
  use the declared `0.005` PLAIN-oracle tolerance for the original FLOAT RLE
  `float_precision=2` quantization and a separate strict CompressIoTDB peer check.
- Noise preflight: passed on Q1, Q6, Q10, QT1, and QT2; maximum CV was `0.2443` against a `0.30`
  threshold.
- Timing: `paper-aligned-short`, 2 warmups and 6 measurements per case. The requested 10
  measurements were reduced by the runner's ETA guard to fit the hard deadline.
- Total wall time: `4025.19 s` (`67.09 min`), below the `5400 s` limit.
- The estimated 50-warmup + 150-measurement protocol was `123757.53 s` (`34.38 h`), so this result
  is not labeled an exact paper reproduction.

### Memory-accounting note

This result predates the absolute-memory correction made on 2026-08-26. During this run, an empty
`MEMORY_SIZE` let each DataNode advertise an automatically derived maximum heap of about 992 GiB
on the 2 TiB host, although actual resident memory differed by variant. The four variants used the
same auto-sizing rule, so the published measurements remain the recorded end-to-end result, but
they must not be described as a 24 GiB-per-DataNode experiment. All subsequent runs use a fixed
24 GiB DataNode budget and 2 GiB ConfigNode budget; comparisons across this boundary must report
the change.

## Storage

The size fraction is TsFile bytes divided by Uncompressed TsFile bytes; lower is better.

| Variant | TsFile bytes | Size fraction | Versus CompressIoTDB |
|---|---:|---:|---:|
| CompressIoTDB | 1,313,705,881 | 0.3184 | 1.0000 |
| IoTDB | 1,313,705,881 | 0.3184 | 1.0000 |
| Uncompressed | 4,126,035,251 | 1.0000 | 3.1408 |
| Secure-Paper | 1,368,829,330 | 0.3318 | 1.0420 |

Secure-Paper adds `4.196%` TsFile storage over the compressed reference.

## Throughput

Values are geometric means of per-query QPS ratios.

| Variant | All vs CompressIoTDB | Q1–Q10 vs CompressIoTDB | QT1–QT3 vs CompressIoTDB | All vs IoTDB |
|---|---:|---:|---:|---:|
| IoTDB | 1.0222 | 0.9827 | 1.1653 | 1.0000 |
| Uncompressed | 0.9721 | 1.0127 | 0.8481 | 0.9510 |
| Secure-Paper | 0.9448 | 0.9472 | 0.9370 | 0.9243 |

Secure-Paper is `0.9638x` IoTDB on Q1–Q10 and `0.8041x` IoTDB on QT1–QT3. The latter should be
read with the short-run noise evidence in mind: IoTDB/QT2 had the largest preflight CV (`0.2443`).
Because Secure-Paper is based on IoTDB 2.0.11 while the paper baselines are 1.3.3, these ratios
measure the complete current system, not encryption cost in isolation. In particular, per-query
speedups and regressions include query-engine version differences. A same-version 2.0.11 normal
TsFile control is required before attributing the residual delta specifically to authentication.

Per-query Secure-Paper QPS ratios:

| Query | vs CompressIoTDB | vs IoTDB |
|---|---:|---:|
| Q1 | 0.7807 | 0.8715 |
| Q2 | 0.6735 | 0.6849 |
| Q3 | 0.7388 | 0.9177 |
| Q4 | 1.5777 | 0.9307 |
| Q5 | 0.9335 | 0.9227 |
| Q6 | 0.9477 | 0.9292 |
| Q7 | 0.9902 | 0.8655 |
| Q8 | 0.8358 | 0.7651 |
| Q9 | 1.2930 | 1.4260 |
| Q10 | 1.0015 | 1.6756 |
| QT1 | 0.9143 | 0.9316 |
| QT2 | 0.9389 | 0.7232 |
| QT3 | 0.9585 | 0.7717 |

## Evidence

- Correctness: `/mnt/nvme2/home/tangyuxin/ccdb-paper-workspace/results/correctness-paper-paired-v5-20260825`
- Timing and compression: `/mnt/nvme2/home/tangyuxin/ccdb-paper-workspace/results/paper-throughput-paired-v2-20260825`
- Dataset manifest identity: `511c3de5253e09dbc1d8f793f3f7fad2be3378d7452b0b5479854cce7a5394ff`

The runner verified storage membership, sizes, and modification times again after timing before
writing `run.json` with status `PASS`.
