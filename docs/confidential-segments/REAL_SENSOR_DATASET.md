# Real sensor dataset manifest

Dataset: Numenta Anomaly Benchmark, `machine_temperature_system_failure.csv`  
Upstream repository: `https://github.com/numenta/NAB`  
Pinned commit: `ea702d75cc2258d9d7dd35ca8e5e2539d71f3140`  
Pinned source: `data/realKnownCause/machine_temperature_system_failure.csv`  
SHA-256: `92bf5b87fc7f9bba8ca0b7ec63ccaac8cb4a1371a258e8c29a10ae9c018d82a4`  
CSV records: 22,695 plus one header row  
Bytes: 732,223  
License: MIT, `https://github.com/numenta/NAB/blob/ea702d75cc2258d9d7dd35ca8e5e2539d71f3140/LICENSE.txt`

NAB describes its corpus as a mixture of real-world and artificial time series and places this
file under `data/realKnownCause`. The M8 full profile uses the complete value sequence as a DOUBLE
TS_2DIFF case; the original timestamp order is preserved as row order and mapped to zero-based
TsFile timestamps so the frozen B0 and final readers receive exactly the same legal ordered input.
No anomaly labels participate in this storage/query benchmark.

The dataset must be provisioned locally by the user; the validation and benchmark paths do not
download it. `benchmarks/confidential-segments/verify_real_sensor_dataset.py` checks the exact
digest, header, byte length, data-row count, parsed value count and value syntax, then writes
`real-sensor-manifest.json`. A missing input only reports the requested local path and frozen
requirements. The artifact runner records the verified digest in its environment and dataset
manifests.

The full-profile runner also passes this same verified file to `B0EncodingBaselineTest` and
`M2AuthenticatedSegmentBenchmarkTest`. Their encoded length, logical length, decoded count,
`C_payload` and SHA-256 are compared exactly by `analyze_m8.py`. The real series is one of twelve
full-profile G2 payload keys; the focused frozen-B0/current-secure matrix passes all twelve rows.
The offline validation later passed and the same pinned input was used by the completed
`m8_full_ba70399_20260810_clean1` full-profile artifact. Dataset validation is input evidence; it
does not by itself imply a performance Gate PASS.
