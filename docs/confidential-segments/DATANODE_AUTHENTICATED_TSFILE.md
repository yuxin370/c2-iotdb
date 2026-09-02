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

## Recovery boundary

A complete version-5 file is reopened through the normal `RestorableTsFileIOWriter` factory and is
recognized as complete after its prefix, manifest, and standard metadata have been authenticated.
An incomplete authenticated generation is never truncated and appended in place: doing so could
reuse a nonce domain without a committed manifest. Recovery fails closed and must replay trusted
WAL/source data into a new file identity. Plain version-4 recovery behavior is unchanged.

Until authenticated manifest checkpoints for active files are implemented, SQL should consume
sealed secure files. Online secure writes are therefore an explicit experimental opt-in; secure
reads and mixed version-4/version-5 deployments remain the default supported path.
