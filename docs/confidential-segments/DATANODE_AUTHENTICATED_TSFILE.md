# DataNode authenticated TsFile integration

The DataNode integration is deliberately limited to the existing TsFile reader and writer
creation points. Query planning, SQL operators, accumulators, and transformers do not depend on
the authenticated format. After authentication, a version-5 file exposes the same encoded
`Column` implementations as an ordinary compressed TsFile.

## Key provider

Production deployments should implement `AuthenticatedTsFileKeyProvider` and install exactly one
provider with `ServiceLoader`, or set
`-Diotdb.authenticated_tsfile.key_provider_class=<provider-class>`. A provider may select keys by
absolute file path and may independently allow `READ` and `WRITE_NEW` access. Key material is
process-owned and is never accepted in SQL or a benchmark command line.

For isolated experiments, the built-in provider accepts the master key from
`IOTDB_AUTHENTICATED_TSFILE_MASTER_KEY_HEX`. It recognizes secure reads from the version-5 file
header, so ordinary version-4 files continue through the normal reader. The following optional
environment variables configure the format:

- `IOTDB_AUTHENTICATED_TSFILE_KEY_ID`
- `IOTDB_AUTHENTICATED_TSFILE_EXTERNAL_GENERATION`
- `IOTDB_AUTHENTICATED_TSFILE_FILE_EPOCH`
- `IOTDB_AUTHENTICATED_TSFILE_LEAKAGE_MODE`
- `IOTDB_AUTHENTICATED_TSFILE_SEGMENT_LAYOUT`
- `IOTDB_AUTHENTICATED_TSFILE_QUERY_MODE`

The built-in provider is read-only by default. Setting
`IOTDB_AUTHENTICATED_TSFILE_ENABLE_WRITES=true` makes newly created DataNode TsFiles use the secure
writer. This opt-in prevents a read experiment from accidentally changing the storage format.

## Verified reads and result streaming

The reader retains the standard metadata bytes authenticated against the manifest and serves
subsequent metadata reads from that buffer. Payloads remain demand-read and must pass their required
checks before entering execution. Directory validation resolves dependency producers once; range
selection closes over those indexes without repeatedly searching for producers.

SQL execution streams verified batches. If a later required page fails authentication, the query
terminates with an error. Batches already returned are a verified prefix, not a successfully completed
query result. This does not require pre-scanning all payloads or buffering the entire result.

Adaptive compares the candidate segment layout against the actual stored whole-page body,
including compression and estimated framing costs. Both layouts retain direct compressed-column
execution. Nonaligned time and value phases share one whole-page authentication and decompression.
The cost score and storage threshold are estimates, not universal latency or size guarantees.

Protected files use exclusive `.mods2` deletion logs with chained HMAC-SHA256 authentication.
The key derives from the immutable file identity and root key, and survives root-key rewrapping.
Record lengths, contents, order, and normal/compaction log roles are authenticated. Query-local
indexes are published only after the log snapshot verifies. Reopening an append stream verifies the
existing chain once; subsequent writes append incrementally and force persistence. Unprotected
shared and legacy deletion logs are rejected for authenticated files.

There is no trusted persistent version anchor. Replaying a valid old log, truncating to a complete
old prefix, or removing the log to restore the empty state remains undetectable. Incomplete records
and content tampering fail the query. Deletion metadata is authenticated but not encrypted.

## Recovery boundary

A complete version-5 file is reopened through the normal `RestorableTsFileIOWriter` factory and is
recognized as complete after its prefix, manifest, and standard metadata have been authenticated.
An incomplete authenticated generation is never truncated and appended in place: doing so could
reuse a nonce domain without a committed manifest. Recovery fails closed and must replay trusted
WAL/source data into a new file identity. Plain version-4 recovery behavior is unchanged.

Until authenticated manifest checkpoints for active files are implemented, SQL should consume
sealed secure files. Online secure writes are therefore an explicit experimental opt-in; secure
reads and mixed version-4/version-5 deployments remain the default supported path.

Authenticated conversion, rewriting, append replacement, and key rewrapping force the containing
directory after atomic replacement and before reporting completion. This relies on the filesystem's
atomic-move and directory-persistence support.

## Adaptive layout diagnostic

The reader-level diagnostic in
[`results/e13-adaptive-layout-20261113`](../../results/e13-adaptive-layout-20261113/summary.json)
uses 65,536 values per file, RLE/Ts2Diff/Dictionary/Plain encoding, aligned and nonaligned data,
uncompressed and Snappy pages, five warm-ups and fifteen measurements per case, and two repetitions.
All four variants agree on result counts and digests across 464 matched cases (27,840 timed queries).
Encrypted variants report authenticated direct execution; invalid initial control runs are excluded.

Across cases, the geometric mean of median latency ratios is 1.016 for Adaptive/Whole-Page and
1.000 for Adaptive/Forced-Segmented. These small differences do not establish a latency advantage.
Total storage overhead over plaintext is 3.9% for Whole-Page, 7.1% for Forced-Segmented, and 5.8%
for Adaptive. Aggregate operators benefit from compressed-column execution, while some scans remain
slower than plaintext. Consequently the diagnostic supports preserving compressed execution under
both authentication layouts, not a universal zero-overhead claim.

These are warm-cache synthetic reader measurements in the sandbox, without JDBC or fixed NUMA
memory placement. Corrected encrypted controls were measured after the retained Plain and Adaptive
runs. The observations are diagnostic and do not replace the end-to-end evaluation.
