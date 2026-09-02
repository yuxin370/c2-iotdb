# M8 performance optimization recommendations

Status: **POST-M8 ENGINEERING ADVICE — NOT PART OF THE FROZEN RESULT**
Updated: 2026-08-13

## Evidence-based diagnosis

The retained ten-repeat profile completed all 140 groups and 292,320 raw observations without a
correctness, row-count or result-digest mismatch. Its B0/B0_REPEAT noise prerequisite nevertheless
failed: only 2 of 4,176 keys were within the frozen 1% envelope, with median envelope 7.952%.
Consequently, the ratios below are diagnostic point estimates, not G1/G3 decisions:

| Diagnostic | Frozen observation |
| --- | ---: |
| SECURE/B0 median QPS | 0.776 |
| SECURE/B0 pagination (`offset_10_limit_100`) median QPS | 0.021 |
| SECURE/BSEG_SELECT_MATERIALIZE median QPS on direct-selective keys | 1.038 |
| SECURE/B0 median RSS | 1.165 |
| SECURE/B0 median peak heap | 1.030 |
| SECURE/B0 median peak old generation | 3.177 |
| SECURE/B0 median allocated bytes/query | 1.224 |
| SECURE/B0 median direct buffer | 1.164 |
| SECURE whole-page fallback observations | 32,760 / 41,760 |

The direct-versus-materialized ablation is the encouraging result: direct execution already beats
selected materialization at the median for the subset that reaches that path. The largest problem
is therefore not AES-GCM alone. It is how often the public query path scans/materializes too much,
plus per-segment allocation and crypto setup.

## Prioritized work

### P0 — push pagination into the verified public query pipeline

`TsFileReader.query(expression, options)` currently consumes the complete `QueryDataSet`, stores
every row in an `ArrayList`, sorts it, and only then applies OFFSET/LIMIT. This explains why a query
returning at most 100 rows can be dramatically slower than B0.

Implement a two-phase authenticated plan:

1. verify the complete committed v5 generation before publishing a result handle, preserving the
   existing publication barrier;
2. for ascending scans, skip OFFSET rows in the iterator and stop after LIMIT rows instead of
   retaining the full result;
3. for descending scans, iterate page/chunk metadata in reverse order where semantics allow it;
   otherwise use a bounded top-k structure rather than a full-result sort;
4. apply real `.mods2` deletion intervals and null semantics before counting OFFSET/LIMIT;
5. retain stable telemetry distinguishing verification bytes from selected/decrypted bytes.

This work must not return a partial dataset before all later authenticated pages required by the
committed generation have been verified. It also must not retry a failed v5 read through legacy v4.

### P1 — prune pages and chunks before segment open

`queryAuthenticatedAlignedColumns` currently walks every page in the stored time chunk. Add
authenticated page/chunk time bounds to the plan so point, narrow and range queries reject
non-overlapping pages before opening segment containers. Value-statistics pruning is safe only when
the statistics are covered by the authenticated manifest or are treated as hints followed by
authenticated verification.

Measure this change with `selected_ciphertext_bytes`, `available_ciphertext_bytes` and
`opened_segment_count`. A selective label alone is not proof of reduced work.

### P1 — amortize key derivation and cipher initialization

The current segment codec performs HKDF expansion, allocates a plaintext array, obtains a new
`Cipher`, constructs nonce/AAD objects and initializes AES-GCM for each opened segment.

Safe optimizations are:

- cache derived keys by `(KeyPurpose, keyEpoch)` inside one `FileCryptoContext`, bound the cache,
  wipe it on close and never share it across file identities;
- reuse per-thread `Cipher` instances, but reinitialize them for every segment nonce and AAD;
- pre-encode immutable AAD prefixes and append only descriptor-varying fields;
- batch adjacent segment opens to reduce virtual calls and object churn;
- pool bounded direct/heap buffers and wipe plaintext before reuse or release.

Nonce allocation, descriptor identity, tag verification and failure classification are invariant.
No optimization may reuse a nonce/key pair, publish unauthenticated bytes, retain plaintext in a
cross-query cache or weaken zeroization after failure.

### P2 — increase direct compressed execution coverage

Only 8,280 SECURE observations reached `AUTHENTICATED_SELECTIVE_DIRECT`; 32,760 used whole-page
fallback. Prioritize the stable fallback groups:

- `NON_ALIGNED_LAYOUT`: share authenticated time selection across non-aligned value chunks;
- `OPERATOR_REQUIRES_MATERIALIZATION`: implement COUNT/MIN/MAX and then SUM/AVG on verified
  compressed columns where the encoder's semantics permit it;
- `SELECTIVE_EXECUTION_DECLINED`: distinguish genuinely unsupported encodings from cost-model
  choices and choose materialization only when its estimated cost is lower.

Engine aggregation remains an engine operation. A harness-side scan may be an oracle, but must not
be labeled `aggregation_execution_layer=ENGINE`.

### P2 — reduce manifest and telemetry allocation

Cache parsed, authenticated directories for the lifetime of a reader session; store compact
primitive arrays for offsets/lengths; accumulate telemetry in per-query primitive counters and
publish one immutable report at completion. These changes target the observed allocation and old
generation ratios without retaining plaintext.

## What “no throughput loss” would require

Systems such as vectorized analytical engines hide cryptographic cost by doing useful work in
large batches, pruning aggressively and keeping the hot path allocation-light. The same principle
is applicable here: AES-GCM itself is hardware accelerated on the measured CPU, but invoking it for
too many small segments cannot be free.

A defensible claim is workload-specific: authenticated selective reading can offset its crypto
cost when it avoids enough I/O, decompression and materialization. A universal zero-overhead claim
is not supported. The empirical break-even figure in the M9 package should be used to select segment
size and fallback thresholds after a statistically stable rerun.

## Validation order for a future optimization phase

1. Add microbenchmarks for pagination materialization, HKDF/cipher setup, per-segment allocation and
   page pruning; these diagnose mechanisms but do not replace the system benchmark.
2. Re-run focused public-entry correctness, publication-barrier, tamper, nonce and lifecycle tests
   after every production change.
3. Run the short stability preflight before any measurement; use the focused B0/SECURE core profile
   for ordinary regression work. Reserve the ten-repeat publication profile for an explicit need
   to refresh formal G1/G2/G3 evidence.
4. Use a new output directory, commit and source-content identity. Never overwrite or reinterpret
   `m8_full_ba70399_20260810_clean1`.
5. Only a new complete ten-repeat run under the frozen analyzer may produce new G1/G2/G3 decisions.

This plan is optional follow-on research. M9 completion depends on faithfully packaging the frozen
result, not on implementing these optimizations.
