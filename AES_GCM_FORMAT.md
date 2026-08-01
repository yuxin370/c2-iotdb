# AES-GCM page encryption format

> **PROTOTYPE-ONLY (AGCM/PGCM v1).** These bytes are not the production confidential format.
> Production dispatch fails closed with `PROTOTYPE_FORMAT_UNSUPPORTED`; the implementation is
> available only when the explicit offline-migration/test property
> `tsfile.confidential.prototype.migration.enabled=true` is set. The normative format is
> `docs/confidential-segments/AUTHENTICATED_SEGMENT_FORMAT_V1.md` (`CCDB-AS-1.0`).

TsFile page encryption uses compress-then-encrypt. Unencrypted page bodies retain the existing
layout. Encrypted page bodies use one of the versioned formats below, and the existing
`PageHeader.compressedSize` field records the complete stored body size so page skipping remains
compatible.

## Whole-page envelope (`AGCM`, version 1)

| Field | Size | Meaning |
| --- | ---: | --- |
| magic | 4 bytes | ASCII `AGCM` |
| encryptionVersion | 1 byte | `1` |
| ciphertextSize | 4 bytes | AES-GCM ciphertext bytes, excluding the tag |
| nonceSize | 1 byte | `12` |
| tagSize | 1 byte | `16` |
| nonce | 12 bytes | Fresh random nonce |
| ciphertext | `ciphertextSize` | Encrypted compressed page |
| tag | 16 bytes | GCM authentication tag |

The fixed header and nonce are authenticated as additional data. AES keys of 128, 192, and 256
bits are accepted. Each new TsFile receives a random 128-bit data-encryption key (DEK); the
configured master key encrypts only that DEK in file metadata. Force-append reuses the DEK read
from a complete file's metadata, so old and appended pages remain under the same per-file key.
Because the current TsFile layout writes encryption metadata only in the footer, an encrypted file
that crashes before writing its footer cannot recover a random DEK from the incomplete file alone;
a future file-header revision must add an early wrapped-DEK record to support that recovery case.

## Retired TS_2DIFF pack envelope (`PGCM`, version 1)

The PGCM implementation and all writer/reader dispatch were removed in M3. The magic is retained
only for deterministic rejection with `PROTOTYPE_FORMAT_UNSUPPORTED`; there is no in-process PGCM
migration reader. Any forensic/offline conversion must use a quarantined pre-M3 toolchain and then
rewrite into CCDB-AS-1.0.

For uncompressed aligned time pages and aligned `INT32`, `DATE`, `INT64`, or `TIMESTAMP` value
pages encoded with `TS_2DIFF`, every encoded pack is placed in a separate `AGCM` envelope. The
`PGCM` header records the plaintext page size, prefix size, frame count, and each serialized frame
size. A value-page prefix contains the row count and bitmap.

Each encrypted frame prepends the outer sizes, frame count, and frame ordinal to the authenticated
plaintext. This detects header modification and frame reordering. The aligned `ValuePageReader`
direct-column path decrypts the prefix first and then only the TS_2DIFF packs needed by the selected
row range. Each pack becomes a `DeltaEncodedColumn`, so aggregation can consume the bit-packed
residuals without constructing an array of absolute values. Readers that require row-wise decoding
fall back to authenticated full-page reconstruction.

Pages using an outer compressor such as LZ4 use the whole-page envelope because outer compression
removes the encoded pack boundaries. Existing unencrypted files remain readable without format
migration.
