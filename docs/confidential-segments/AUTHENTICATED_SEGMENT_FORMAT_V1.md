<!--

    Licensed to the Apache Software Foundation (ASF) under one
    or more contributor license agreements.  See the NOTICE file
    distributed with this work for additional information
    regarding copyright ownership.  The ASF licenses this file
    to you under the Apache License, Version 2.0 (the
    "License"); you may not use this file except in compliance
    with the License.  You may obtain a copy of the License at

        http://www.apache.org/licenses/LICENSE-2.0

    Unless required by applicable law or agreed to in writing,
    software distributed under the License is distributed on an
    "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
    KIND, either express or implied.  See the License for the
    specific language governing permissions and limitations
    under the License.

-->

# Confidential authenticated-segment format v1

Status: **FROZEN**

Design identifier: `CCDB-AS-1.0`

Freeze date: 2026-07-28
Applies to: RLE, Dictionary and TS_2DIFF in Java TsFile

Changes to this document after freeze require a numbered design amendment that rechecks all three
encoding mappings, the attack matrix and the G1/G2/G3/G4 measurement contract. An implementation
must not silently reinterpret version 1 bytes.

## 1. Scope and invariants

The format creates one security/storage contract for three different natural encoding units. It
does not create a parallel encrypted `Column` hierarchy.

```text
untrusted range + descriptor
  -> EncryptedSegment
  -> AuthenticatedSegmentCodec.open
  -> VerifiedCompressedSegment
  -> EncodingSegmentAdapter.toColumn
  -> existing DeltaEncodedColumn / RunLengthEncodedColumn /
     DictionaryColumn / SegmentedColumn
```

The following are type and runtime invariants:

1. `EncryptedSegment` is a storage reference and never implements `Column`.
2. `VerifiedCompressedSegment` is constructible only inside the successful AEAD open path. It
   owns or leases a bounded plaintext buffer, contains no key, and never implements `Column`.
3. Every adapter accepts `VerifiedCompressedSegment`, never arbitrary bytes or ciphertext.
4. Existing columns contain no key, nonce, tag, ciphertext, decryptor or authentication flag.
5. A `Column` getter performs no I/O, key lookup, authentication or decryption.
6. A selector returns data and dependency segments. Query code never accepts a user-provided
   segment ordinal.
7. Directory/statistics bytes are verified before they influence skipping or selection.
8. Selected ciphertext commitments and all selected dependency commitments are preflight-verified
   before the first result is published.
9. Authentication, identity, dependency, bounds and version failures abort the query; none becomes
   null, an empty page, an ordinary decompression error or an unencrypted fallback.

## 2. Version and compatibility boundary

- Feature off writes the current TsFile version and byte layout unchanged.
- Feature on writes TsFile version 5. Immediately after the existing head magic and version byte
  comes `CryptoHeaderV1`.
- A new reader accepts existing unencrypted and legacy-encrypted versions through their existing
  paths. It dispatches version 5 only through this specification.
- An old reader rejects version 5 at the file-version check. It must not interpret encrypted bytes
  as corrupt compressed data.
- `AGCM v1` and `PGCM v1` are prototype-only. The production reader returns
  `PROTOTYPE_FORMAT_UNSUPPORTED`; an offline migration tool may read them behind an explicit test
  flag. They are not aliases for this version.
- Unknown major versions, nonzero reserved fields or unknown required feature bits fail closed.
  Unknown optional bits may be ignored only when the bit registry explicitly says so.

All fixed-width integers below are unsigned big-endian unless named `i64`. Signed integers are
two's-complement big-endian. Variable integers are minimally encoded ULEB128; signed deltas use
minimal ZigZag+ULEB128. Non-minimal encodings are malformed. Length arithmetic is checked before
allocation, addition or narrowing.

### 2.1 Format/version/feature compatibility matrix

| Stored artifact | Writer/config | CCDB-AS-aware reader | Pre-v5 reader | Security result |
| --- | --- | --- | --- | --- |
| Existing TsFile v3/v4, unencrypted | feature off | existing v3/v4 path | supported as before | No CCDB-AS claim |
| Existing TsFile v3/v4, legacy encryption | legacy writer/config | existing legacy semantics or explicit legacy rejection | existing capability | No CCDB-AS segment/manifest claim |
| TsFile v5, STRICT, segment-capable | feature on, supported adapter | require key provider; verify header/manifest/directory/segments | reject at version dispatch | Full v1 authenticated-segment semantics |
| TsFile v5, PERFORMANCE, segment-capable | explicit leakage opt-in | same, with authenticated public directory fields | reject at version dispatch | Same integrity; additional documented leakage |
| TsFile v5, authenticated whole-page fallback | feature on, unsupported/cost/compressor fallback | verify v1 chain, then open entire page | reject at version dispatch | Authenticated, not selective |
| AGCM v1 / PGCM v1 prototype | prototype-only writer | `PROTOTYPE_FORMAT_UNSUPPORTED`, except explicit offline migration tool | unsupported/undefined | Never reported as CCDB-AS v1 |
| TsFile v5, unknown header major/minor or required flag | any | `UNSUPPORTED_SECURE_VERSION` before page exposure | reject | Fail closed |
| TsFile v5, unknown descriptor/container reserved bit | any | malformed/unsupported as the relevant registry requires | reject | Fail closed |
| TsFile v5 with missing/wrong key | feature on | `KEY_UNAVAILABLE` or `AUTHENTICATION_FAILED`; no legacy retry | reject | Fail closed |

Feature-off controls writing only: it never authorizes a new reader to treat a v5 file as legacy.
The v1 feature registry is deliberately closed:

| Location | v1 accepted value |
| --- | --- |
| `CryptoHeader.requiredFlags` | zero only |
| `CryptoHeader.optionalFlags` | bit 0 `EXTERNAL_GENERATION_ABSENT`; other bits require registry entry/amendment |
| `CryptoHeader.leakageMode` | 0 STRICT, 1 PERFORMANCE |
| `ASC1.flags` | zero STRICT or bit 0 PERFORMANCE |
| `Descriptor.featureFlags` | zero only |
| `Descriptor.selectionFlags` | zero or bit 0 `TIME_RANGE_PRESENT` |
| Manifest approved leakage flags | exact subset authenticated by the matching header/mode; no security-semantic unknown bit |

## 3. Stable identifiers

Existing TsFile wire IDs are stored in an unsigned 16-bit field with a zero high byte:

- encodings: Dictionary `1`, RLE `2`, TS_2DIFF `4`;
- data types: Boolean `0`, INT32 `1`, INT64 `2`, FLOAT `3`, DOUBLE `4`, TEXT `5`, TIMESTAMP `8`,
  DATE `9`, BLOB `10`, STRING `11`;
- compressors: uncompressed `0`, Snappy `1`, GZIP `2`, LZ4 `7`, ZSTD `8`, LZMA2 `9`.

Object domains are stable bytes:

| ID | Domain |
| ---: | --- |
| 1 | crypto header authentication |
| 2 | epoch reservation |
| 3 | page directory |
| 4 | data/dependency segment |
| 5 | file manifest |
| 6 | root-DEK wrapping context |

These are logical registry IDs, not a universal byte prefix. DescriptorV1 serializes domain 4,
PageIdentityV1 serializes domain 3, and the root-wrap context serializes domain 6. Header,
reservation and manifest use their exact versioned magic/label plus purpose-separated keys as
section 5.2 specifies; an implementation must not invent an extra domain byte.

Segment kinds are stable bytes:

| ID | Kind |
| ---: | --- |
| 1 | `WHOLE_PAGE` authenticated fallback |
| 2 | `ENCODING_PREFIX` |
| 3 | `ALIGNED_BITMAP` |
| 4 | `RLE_RUNS` |
| 5 | `DICT_VALUES` |
| 6 | `DICT_IDS` |
| 7 | `TS2DIFF_PACKS` |
| 8 | `AUTHENTICATED_STATISTICS` |

## 4. File identity and measurement identity

Every new secure file receives a random 128-bit `fileId`, random 256-bit root DEK and unsigned
64-bit `fileEpoch`. `fileEpoch` is supplied by an external trusted generation source when one is
configured. Otherwise it is generated locally and the header flag `EXTERNAL_GENERATION_ABSENT` is
set. In that mode whole-file rollback is explicitly outside the protection boundary.

The fixed 32-byte measurement commitment is:

```text
SHA-256(
  u32(len(tableUtf8)) || tableUtf8 ||
  u32(len(deviceIdSerialization)) || deviceIdSerialization ||
  u32(len(measurementUtf8)) || measurementUtf8 ||
  u16(dataTypeId) || u16(encodingId) || u8(alignedFlag)
)
```

Strings use Unicode NFC followed by UTF-8. A missing table is encoded as length zero, not the text
`null`. Device identity uses the existing canonical `IDeviceID` serializer, not `toString()`.

## 5. Canonical segment descriptor and AAD

`DescriptorV1` is always exactly 216 bytes. The on-disk directory is compact, but parsing it must
reconstruct this exact form before seal/open.

| Offset | Size | Field |
| ---: | ---: | --- |
| 0 | 2 | u16 descriptor version = 1 |
| 2 | 1 | u8 object domain = 4 |
| 3 | 1 | u8 segment kind |
| 4 | 4 | u32 feature flags |
| 8 | 16 | fileId |
| 24 | 8 | u64 fileEpoch |
| 32 | 4 | u32 manifest generation |
| 36 | 4 | u32 key epoch |
| 40 | 4 | u32 chunk-group ordinal |
| 44 | 4 | u32 chunk ordinal within group |
| 48 | 4 | u32 page ordinal within chunk |
| 52 | 4 | u32 column ordinal; time column is zero, values start at one |
| 56 | 32 | measurement identity commitment |
| 88 | 2 | u16 encoding ID |
| 90 | 2 | u16 data-type ID |
| 92 | 2 | u16 compression ID |
| 94 | 2 | u16 reserved zero |
| 96 | 4 | u32 segment ordinal within page/container |
| 100 | 8 | u64 logical start within column/page coordinate space |
| 108 | 4 | u32 logical count |
| 112 | 4 | u32 selection/statistics flags |
| 116 | 8 | i64 timeMin, or zero when absent |
| 124 | 8 | i64 timeMax, or zero when absent |
| 132 | 8 | u64 ciphertext offset relative to ciphertext area |
| 140 | 4 | u32 stored ciphertext length including 16-byte tag |
| 144 | 4 | u32 plaintext length after per-segment decompression |
| 148 | 16 | dependency ID; all zero when absent |
| 164 | 4 | u32 dependency version |
| 168 | 32 | dependency root; all zero when absent |
| 200 | 8 | u64 nonce counter |
| 208 | 4 | i32 adapter parameter 0 |
| 212 | 4 | i32 adapter parameter 1 |

The canonical segment AAD is:

```text
ASCII("CCDB-AUTHSEG-V1") || 0x00 || u32(216) || DescriptorV1
```

The ASCII portion plus NUL is exactly 16 bytes. Java object hashes, enum ordinals, locale-dependent
formatting and `toString()` are forbidden. A change to any descriptor field requires a new major
format or an additive, explicitly versioned descriptor.

`ciphertextLength` includes the GCM tag; plaintext length is the encoded slice length after its
optional independent compressor is reversed. `logicalStart + logicalCount`, offsets and lengths
must not overflow and must remain inside their authenticated page/container bounds.

### 5.1 Descriptor defaults and validity rules

Version 1 uses the following canonical defaults. A parser must reject an alternative spelling of
the same semantic value rather than normalizing it after authentication.

| Condition | Canonical v1 representation |
| --- | --- |
| No descriptor feature | `featureFlags = 0`; every nonzero v1 bit is unsupported |
| No time range | `selectionFlags` bit 0 clear and both `timeMin`/`timeMax` equal zero |
| Time range present | `selectionFlags` bit 0 set and `timeMin <= timeMax`; all other bits are zero |
| No dependency | `dependencyId[16]`, `dependencyRoot[32]` all zero and `dependencyVersion = 0` |
| Dependency present | nonzero ID/root, `dependencyVersion = 1`, and an exact authenticated directory-table match |
| No independent compressor | `compressionId = 0` (`UNCOMPRESSED`) |
| No kind-specific parameter | corresponding `adapter parameter` is signed integer zero |
| Reserved field | all zero; nonzero is `MALFORMED_SECURE_FORMAT` |
| Data segment cardinality | `logicalCount > 0`; kind-specific dependency objects use the mapping in section 10.5 |
| Nonce-bearing object | `keyEpoch > 0`, `nonceCounter > 0`; counter zero is reservation-only |

`logicalStart` is zero-based in the page's value coordinate space. For an aligned value page it
counts non-null encoded values; `ALIGNED_BITMAP` maps row coordinates to that value coordinate.
For a time page it is also the page row coordinate. Ordinals are unsigned values carried in fixed
signed Java primitives; parsing and arithmetic use unsigned widening and checked bounds.

### 5.2 Exact AAD and domain-separation registry

Domain separation is the tuple `(HKDF key purpose, fixed object label or authenticated magic,
canonical identity, version)`. Reusing only a textual label or only a derived key is not a valid
implementation. The exact v1 authentication inputs are:

| Object | Derived key / nonce | Exact AAD, in byte order |
| --- | --- | --- |
| Crypto header | `K(HEADER, headerKeyEpoch)` / `concat(ASCII("HDR1"), u64(0))` | exact `CSH1` bytes from magic through `wrappedRootDek`, excluding `headerTag`; the authenticated magic and 1.1 version are its label/version |
| Epoch reservation | `K(RESERVATION, keyEpoch)` / `concat(u32(nonceDomain), u64(0))` | `u8(CRYPTO_EPOCH=6)` followed by exact fixed `CER1` bytes from magic through `previousManifestRoot`, excluding tag |
| Page directory, STRICT | `K(DIRECTORY, keyEpoch)` / allocated nonce | `concat(ASCII("CCDB-DIRECTORY1"), 0x00, ASC1Header[36], PageIdentityV1[80])`; directory plaintext is the GCM plaintext |
| Page directory, PERFORMANCE | same | STRICT AAD followed by the exact plaintext directory bytes; GCM plaintext is empty |
| Data/dependency segment | `K(SEGMENT, keyEpoch)` / allocated nonce | `concat(ASCII("CCDB-AUTHSEG-V1"), 0x00, u32(216), DescriptorV1[216])` |
| File manifest | `K(MANIFEST, keyEpoch)` / allocated nonce | `concat(ASCII("CCDB-MANIFEST-1"), 0x00, SHA-256(CryptoHeaderV1), AMF1Preamble[28])` |
| Root-DEK wrapping context | provider wrapping key / provider-defined nonce | `concat(u8(6), fileId[16], u64(fileEpoch), u32(headerKeyEpoch), SHA-256(keyIdUtf8))`; the provider must bind this exact context |

`PageIdentityV1` is exactly 80 bytes and is serialized as follows:

| Offset | Size | Field |
| ---: | ---: | --- |
| 0 | 2 | page-identity version = 1 |
| 2 | 1 | object domain = 3 (directory) |
| 3 | 1 | reserved zero |
| 4 | 16 | fileId |
| 20 | 8 | fileEpoch |
| 28 | 4 | manifest generation |
| 32 | 4 | chunk-group ordinal |
| 36 | 4 | chunk ordinal |
| 40 | 4 | page ordinal |
| 44 | 4 | column ordinal |
| 48 | 32 | measurement identity commitment |

All labels above are US-ASCII and all fixed-width integers are big-endian. The header and epoch
record use purpose-separated keys and authenticated versioned magic rather than adding another
wire label. The directory and manifest labels are exactly 16 bytes including their terminating
NUL. Unknown labels, versions, reserved bits or non-canonical field encodings fail closed.

## 6. Crypto header

Feature-on layout starts as:

```text
TsFile head magic || TsFile version 5 || CryptoHeaderV1 || EpochReservationV1 || ...
```

`CryptoHeaderV1` is:

| Field | Encoding |
| --- | --- |
| magic | ASCII `CSH1` |
| totalLength | u32, bounded to 1 MiB |
| major/minor | u16 `1`, u16 `1` |
| requiredFlags/optionalFlags | u32, u32 |
| headerKeyEpoch | u32, starts at one and increases for every header rewrap |
| fileId | 16 bytes |
| fileEpoch | u64 |
| externalGeneration | u64; all ones means unavailable |
| leakageMode | u8: 0 strict, 1 performance |
| AEAD/KDF/noncePolicy | u8 `1` AES-256-GCM, u8 `1` HKDF-SHA256, u8 `1` domain+counter |
| reserved | u8 zero |
| keyIdLength | u16, at most 4096 |
| wrapMetadataLength | u32, at most 64 KiB |
| wrappedRootDekLength | u32, at most 64 KiB |
| keyId | UTF-8 bytes |
| wrapMetadata | opaque provider bytes |
| wrappedRootDek | opaque provider ciphertext |
| headerTag | 16 bytes |

The key provider wraps only the random root DEK. Its immutable wrap context is domain 6 plus
`fileId`, `fileEpoch`, `headerKeyEpoch` and `SHA-256(keyId)`. After unwrap, `headerTag` is computed as
AES-GCM with empty plaintext under `K(HEADER, headerKeyEpoch)`, nonce `u32(ASCII("HDR1")) || u64(0)`,
and all preceding header bytes as AAD. `headerKeyEpoch` strictly increases for every metadata-only
rewrap, so a changed header never reuses an AES-GCM key/nonce pair. This catches changes to flags,
identity, provider metadata and wrapped bytes. The exact correction and compatibility audit are in
`DA-001_HEADER_REWRAP_NONCE.md`.
The reader does not expose any page before unwrap and header authentication succeed.

The header is written and forced before any encrypted page. This makes the root DEK discoverable
for crash recovery. Keys and wrapped bytes are never printed in logs or exception messages.

## 7. Key separation and nonce allocation

HKDF uses:

```text
PRK = HKDF-Extract(
  salt = SHA-256("CCDB-AS-1.0" || fileId || u64(fileEpoch)),
  IKM = rootDEK)

K(domain, keyEpoch) = HKDF-Expand(
  PRK,
  "CCDB-AS-1.0/" || domainName || u32(keyEpoch),
  32)
```

Separate 256-bit keys are derived for header, epoch reservation, segment, directory, manifest and
nonce-domain authentication. One key is never reused across those purposes. The frozen hierarchy
is:

| Level | Material | Use and lifetime |
| --- | --- | --- |
| External | master/KMS key identified by `keyId` | Wrap/unwrap only; never encrypts a page and is not stored in the file |
| File | random 256-bit root DEK | One secure file identity; wrapped in the early header; replaced for rewrite/compaction |
| Extracted | `PRK` above | In-memory HKDF state for the same `(fileId,fileEpoch)`; never serialized |
| Epoch/purpose | `K(HEADER)`, `K(RESERVATION)`, `K(SEGMENT)`, `K(DIRECTORY)`, `K(MANIFEST)` | AES-256-GCM keys separated by exact ASCII purpose and positive key epoch |
| Reserved | `K(NONCE)` | Reserved for a future authenticated nonce derivation amendment; it seals no v1 object |

Changing the master/KMS key without changing encoded data is a root-DEK rewrap: it increments
`headerKeyEpoch`, reauthenticates the header and produces a completed manifest generation. Changing
the data key is not a rewrap; it requires rewrite/compaction with a new `fileId`, root DEK and nonce
domain.

Every epoch has an authenticated 32-bit `nonceDomain`. An AES-GCM nonce is exactly:

```text
u32(nonceDomain) || u64(counter)
```

Counter zero is reserved for the epoch record. Object counters start at one, strictly increase,
and are never reused inside an epoch. A single allocator assigns counters even though keys are
domain-separated, simplifying audits. Allocation fails before unsigned 64-bit exhaustion.

Before using an epoch the writer appends and forces `EpochReservationV1`:

| Field | Encoding |
| --- | --- |
| marker/magic | new TsFile marker `CRYPTO_EPOCH`, then ASCII `CER1` |
| totalLength | u32, fixed/bounded parser |
| manifestGeneration | u32 |
| keyEpoch | u32, greater than every complete earlier epoch record |
| nonceDomain | u32 |
| firstCounter/counterLimit | u64/u64 |
| previousManifestRoot | 32 bytes, zero for a new file |
| tag | 16-byte reservation-key GCM tag over preceding bytes, empty plaintext, counter zero |

`force()` must complete before counter one is issued. Recovery scans complete authenticated epoch
records, never resumes their key epoch, chooses `max(keyEpoch)+1`, writes a new reservation and
forces it. A partial record could not have been followed by issued nonces and is truncated. An
authenticated record without a final manifest is still consumed forever. This makes crash safety
an allocator invariant rather than a random-nonce probability claim.

The `CRYPTO_EPOCH` marker byte is part of reservation AAD. The manifest's
`latestEpochRecordDigest` is `SHA-256(marker || complete CER1 record including tag)`. A missing or
changed marker therefore cannot hide a complete reservation inside an otherwise accepted
generation. Recovery accepts truncation only after the last structurally contiguous authenticated
object. A file truncated exactly to an earlier completed generation is a rollback: the external
generation hook detects it, while the documented `FILE_INTERNAL_ONLY` limitation applies when no
such trusted source exists.

Force append verifies the completed manifest, creates a new generation and a new key epoch before
writing. Compaction/rewrite creates a new fileId and root DEK. It never copies ciphertext under a
new identity. Metadata-only key rotation rewraps the root DEK and recomputes header/manifest
authentication without changing segment keys; data-key rotation requires rewrite or a new epoch.

Metadata-only rewrap follows DA-003: it is allowed only when the replacement encoded header has
the same `totalLength` and the latest fixed-size reservation record is unambiguous. A same-directory
staging copy replaces that header and reservation in place, increments header key epoch, manifest
generation and reservation key epoch, preserves the reservation nonce domain under the newly
derived keys, keeps every page/standard-metadata byte and offset unchanged, writes a new manifest,
forces the staging file and atomically replaces the target. A provider change that cannot satisfy
the equal-length header condition is a full rewrite, not metadata-only rewrap.

The durable nonce rule is stronger than "no duplicate was observed": before issuing any nonzero
counter, the writer must have forced the unique authenticated reservation that names its key epoch,
nonce domain and inclusive counter range. A reservation is consumed forever once it is completely
authenticated, even when no completed manifest follows it. Randomness of `nonceDomain` is defense
in depth; uniqueness follows from never reusing a key epoch and never resuming a consumed range.

## 8. Authenticated segment container and directory

A segment-capable page body is one `ASC1` container:

| Field | Encoding |
| --- | --- |
| magic | ASCII `ASC1` |
| version/flags | u16 `1`, u16 |
| directoryStoredLength | u32, max 16 MiB per page |
| segmentCount | u32, max 1,048,576 and consistent with page bounds |
| ciphertextAreaLength | u64 |
| directoryKeyEpoch | u32 |
| directoryNonceCounter | u64 |
| directory bytes | exact stored length |
| directoryTag | 16 bytes |
| ciphertext area | concatenated segment ciphertext+tag frames |

The fixed container header and canonical page identity are directory AAD. In `STRICT`, directory
bytes are AES-GCM ciphertext. In `PERFORMANCE`, directory bytes are plaintext passed as additional
data with an empty GCM plaintext; the tag still authenticates every byte. The manifest commits the
exact header, stored directory bytes and directory tag.

`DirectoryPlaintextV1` contains:

1. version, common page identity, measurement commitment, page logical/time range and counts;
2. a bounded dependency table of `(kind, dependencyId[16], version, root[32])`;
3. `segmentCount` entries in ordinal order;
4. no trailing bytes.

Each compact entry uses minimal ULEB/ZigZag fields in this order:

```text
ordinalDelta, kind,
logicalStartDelta, logicalCount,
ciphertextOffsetDelta, ciphertextLength, plaintextLength,
encodingId, dataTypeId, compressionId,
featureFlags, selectionFlags,
dependencyIndexPlusOne,
timePresence, timeMinDelta, timeMaxDelta,
keyEpoch, nonceCounter,
codecParam0, codecParam1,
ciphertextDigest[32]
```

Offsets are non-overlapping, strictly increasing and within `ciphertextAreaLength`; ordinals are
contiguous from zero; logical ranges are non-overlapping and ordered for data segments. Dependency
objects may cover a different logical range but must precede their consumers in the dependency
graph. Cycles, duplicate IDs, missing dependencies and conflicting roots are invalid.

Each v1 descriptor has zero or one direct predecessor. Multiple semantic prerequisites are
represented by an authenticated acyclic chain, and selection always takes its full transitive
closure. A directory dependency record is exactly `(kind, id[16], version, root[32])`, where:

```text
root = SHA-256(exact producer plaintext)
id = first16(SHA-256(
  ASCII("CCDB-AS-1.0/DEPENDENCY-ID") || 0x00 ||
  PageIdentityV1 || u8(producerKind) || u32(producerOrdinal) || root))
version = 1
```

For v1 there is at most one dependency producer of a given kind in one page container. This makes
dependency resolution deterministic and is sufficient for the three frozen mappings in section
10.5. In particular, Dictionary v1 uses one whole-map `DICT_VALUES` producer. Multiple dictionary
value blocks, fan-in or dependency sets require a numbered format amendment; they are not an
optional reinterpretation of v1.

`ciphertextDigest = SHA-256(stored ciphertext including tag)`. The selector preflight computes this
digest for every selected data/dependency frame before results are published. The segment AEAD tag
then authenticates the reconstructed 216-byte descriptor and plaintext.

### 8.1 Authentication boundary

| Bytes or semantic input | Direct authenticator | Manifest coverage | Trust rule |
| --- | --- | --- | --- |
| ASC1 fixed header and page identity | directory GCM AAD/tag | exact authenticated directory-record digest in page record | May be parsed with caps, never trusted before tag verification |
| Compact directory and public PERFORMANCE fields | directory GCM ciphertext or AAD/tag | same record digest | May drive skip/selection only after directory verification |
| Segment descriptor | reconstructed into segment AAD/tag | directory entry plus page record/root | Must match directory and expected page identity before open |
| Segment ciphertext and tag | segment GCM plus directory SHA-256 preflight | directory digest/root | Preflight entire selection before publishing results |
| Page header/body offsets and statistics | authenticated page record or `AUTHENTICATED_STATISTICS` | ordered manifest page record | Unauthenticated legacy statistics never drive a secure skip |
| Dependency graph | directory tag plus producer/consumer segment tags | directory digest/root | Resolve exact record and full acyclic transitive closure |

## 9. File manifest

The version-5 tail is:

```text
... standard TsFile metadata || metadataSize:u32 ||
ManifestContainerV1 || manifestContainerLength:u32 || tail magic
```

The new reader locates the manifest from the fixed tail, authenticates it, and only then trusts
metadata offsets or statistics. `ManifestContainerV1` contains magic `AMF1`, version, flags,
keyEpoch, nonceCounter, plaintext/ciphertext lengths, ciphertext and 16-byte tag. It is always
encrypted with the manifest key. Its AAD binds `SHA-256(CryptoHeaderV1)` and the container preamble.
The container is capped at 64 MiB; exceeding the cap requires a versioned hierarchical-directory
amendment, never an unbounded allocation.

Manifest plaintext contains, in canonical order:

- fileId, fileEpoch, externalGeneration, generation and completion marker `0xC0DEC0DE`;
- crypto-header digest and latest epoch-record digest;
- previous manifest root (zero for generation one);
- standard metadata offset/length/digest;
- total page/directory/segment counts and logical end;
- one ordered page record containing full page identity, body offset/length, page-header digest,
  authenticated directory digest and logical/time range;
- `directoryRoot = SHA-256(canonical concatenation of all page records)`;
- approved leakage-mode flags and no trailing bytes.

The manifest detects page/directory deletion, duplication, reordering, overlap, truncation and
appended garbage. A selected page header is hashed and compared to its authenticated page record
before any statistic is used. Standard footer metadata is likewise checked against its digest.

Internal rollback is prevented by generation and previous-root chaining. Detecting rollback of an
entire old file plus its old manifest requires the external generation hook. If unavailable the
reader reports `rollbackProtection=FILE_INTERNAL_ONLY` through inspect/telemetry.

## 10. Encoding adapter contract

All adapters implement the same responsibilities:

```text
analyze(original encoded page, page identity, policy)
  -> immutable ordered PlaintextSegmentSpec list + dependencies

toColumn(VerifiedCompressedSegment, VerifiedDependencySet)
  -> existing Column
```

The ordered plaintext slices, including prefix/dependency slices, concatenate byte-for-byte to the
original pre-encryption encoded page. The writer records and tests this equality. Thus segmenting
cannot change `encoded_plaintext` or `C_payload`.

Adapters must validate natural boundaries, logical counts, descriptor fields and dependency roots
before returning a column. They provide conservative selection covers; an unsupported predicate or
operator selects more segments or uses authenticated whole-page fallback, never fewer.

### 10.1 RLE

- Preserve the original package prefix (`varint packageLength` and shared bit-width byte) as an
  `ENCODING_PREFIX` dependency.
- `RLE_RUNS` contains one or more complete internal runs. It never cuts a varint header, repeated
  value or bit-packed payload. One bit-packed run is indivisible.
- For `RLE_RUNS`, `codecParam0` is bit width and `codecParam1` is zero; run modes are reparsed and
  boundary-checked after open. The prefix stores bit width and package length as section 10.5
  specifies.
- The dependency root is SHA-256 of the exact package prefix. Directory logical counts allow a
  range to select a later run without opening preceding runs.
- Long repeated runs stay compressed as `RunLengthEncodedColumn`; mixed results use
  `SegmentedColumn`. Target grouping is policy-controlled in the 4--64 KiB range and never changes
  encoded bytes.

### 10.2 Dictionary

- The exact map prefix and entries are one whole-map `DICT_VALUES` segment. This is the only v1
  layout. Entry-block dictionaries require a numbered amendment because the frozen one-predecessor
  dependency chain cannot name an arbitrary fan-in set without a new dependency-root contract.
- The RLE package prefix for IDs is an `ENCODING_PREFIX`; one or more complete ID runs form each
  `DICT_IDS` segment.
- Every ID descriptor directly binds the ID `ENCODING_PREFIX`; that prefix binds `DICT_VALUES`, so
  the authenticated transitive closure binds dictionary version/root and exact map bytes. An
  aligned map additionally binds `ALIGNED_BITMAP` as the earlier predecessor.
- COUNT or position/null-only work may omit both `DICT_IDS` and `DICT_VALUES` when authenticated
  count/bitmap/deletion facts suffice. Any v1 query that opens IDs also selects their complete
  predecessor closure, including the whole map, before adaptation. Missing entries and
  out-of-range IDs fail closed; they are never null.
- Whole-map v1 reuses the current `BinaryColumn` plus ID columns. Subset dictionaries, ID-driven
  two-phase value-block loading and explicit ID remapping belong to the future entry-block
  amendment and are not v1 behavior.

### 10.3 TS_2DIFF

- `TS2DIFF_PACKS` contains one or more complete packs. Per DA-002, a pack's logical count is
  `residualCount + 1`; the current default encoder therefore emits up to 129 logical values in a
  full natural pack. Default grouping begins at one complete pack, and policy may coalesce
  adjacent packs without changing bytes.
- Pack count, width, min delta and first value remain in authenticated `TS2DIFF_PACKS` ciphertext.
  FLOAT/DOUBLE fixed-point, underflow and raw-bit fallback metadata is an authenticated
  `ENCODING_PREFIX` predecessor. Descriptor logical count must equal the sum of parsed
  `residualCount + 1` values.
- Aligned row count/bitmap is its own `ALIGNED_BITMAP` dependency. It is not an anonymous frame
  zero. Time and value pages use the same adapter and container.
- INT32/DATE, INT64/TIMESTAMP and FLOAT/DOUBLE fixed-point/raw fallback match the existing decoder
  semantics exactly. Open packs become `DeltaEncodedColumn` where supported.
- Authenticated time ranges select time packs; the resulting logical ranges select aligned value
  packs. A path that decrypts all packs is recorded as fallback, not selective support.

### 10.4 Outer compression

- `SEGMENT_CAPABLE`: every exact encoded slice is compressed independently and then sealed. The
  descriptor binds compressor ID and uncompressed plaintext length. No compressor state crosses a
  segment.
- `WHOLE_PAGE`: the legacy page compressor output is one `WHOLE_PAGE` segment in the same codec,
  directory and manifest framework. It is authenticated but not selectively decrypted.
- Writer policy may choose between them only from a documented capability/cost rule. Experiments
  compare identical compressor configurations and report the fallback reason.

### 10.5 Frozen per-field mapping

All rows inherit the common file/page identity, encoding ID, data-type ID, compressor ID, key epoch,
nonce counter, ciphertext offset/length and plaintext length fields. `logicalStart` is in encoded
value coordinates unless the row explicitly says row or dictionary-entry coordinates.

| Segment kind | Exact plaintext slice | `logicalStart`, `logicalCount` | Time fields | Direct predecessor | `codecParam0`, `codecParam1` | Adapter result/use |
| --- | --- | --- | --- | --- | --- | --- |
| `ALIGNED_BITMAP` | existing aligned row-count and bitmap bytes | row start 0, total row count | absent | none | row count, non-null count | Maps row ranges to non-null value ranges; not a `Column` by itself |
| RLE `ENCODING_PREFIX` | FLOAT/DOUBLE metadata when present, package-length varint, shared bit-width byte | 0, total encoded value count | absent | aligned bitmap when aligned, else none | bit width, decoded package byte length | Reconstructs the exact RLE package prefix |
| `RLE_RUNS` | one or more complete RLE or bit-packed runs | first value position, sum of complete-run counts | present only for a time page | RLE prefix | bit width, 0 | `RunLengthEncodedColumn`, primitive column, or `SegmentedColumn` |
| `DICT_VALUES` | existing signed ZigZag-varint entry count plus every `(signed ZigZag-varint byteLength, bytes)` entry, exactly once | 0, dictionary entry count | absent | aligned bitmap when aligned, else none | entry count, exact map-slice byte length | Verified whole-map `BinaryColumn`; never selectively blocked in v1 |
| Dictionary `ENCODING_PREFIX` | ID RLE package-length varint and bit-width byte | 0, total ID count | absent | `DICT_VALUES` | ID bit width, decoded ID-package byte length | Reconstructs the exact ID RLE package prefix |
| `DICT_IDS` | one or more complete RLE ID runs | first ID position, decoded ID count | absent | Dictionary ID prefix | ID bit width, 0 | Bounds-checked `DictionaryColumn`/RLE result using verified transitive map closure |
| TS_2DIFF `ENCODING_PREFIX` | FLOAT/DOUBLE fixed-point/underflow/raw fallback metadata; omitted for integral types | 0, total encoded value count | absent | aligned bitmap when aligned, else none | max point number, declared logical count (`-1` only for the legacy compact metadata spelling) | Restores exact floating-point semantics; not a data column alone |
| `TS2DIFF_PACKS` | one or more complete restart packs | first value position, sum of each `residualCount + 1` | authenticated min/max only for time pages | floating prefix, else aligned bitmap, else none | number of complete packs, 0 | Existing `DeltaEncodedColumn` segments |
| `WHOLE_PAGE` | exact legacy outer-compressor output for the whole encoded page, including any aligned prefix inside it | page start, page logical count | authenticated page time range when available | none | 0, 0 | Authenticate/decompress/decode the complete page; never reported selective |
| `AUTHENTICATED_STATISTICS` | canonical approved statistic record bound to the descriptor page identity | covered range/count | according to statistic schema | none | schema version, statistic kind | Selection input only after verification; never value output |

The required dependency chains are therefore:

```text
RLE aligned:        RLE_RUNS -> ENCODING_PREFIX -> ALIGNED_BITMAP
RLE non-aligned:    RLE_RUNS -> ENCODING_PREFIX
Dictionary aligned: DICT_IDS -> ENCODING_PREFIX -> DICT_VALUES -> ALIGNED_BITMAP
Dictionary plain:   DICT_IDS -> ENCODING_PREFIX -> DICT_VALUES
TS2DIFF float align: TS2DIFF_PACKS -> ENCODING_PREFIX -> ALIGNED_BITMAP
TS2DIFF int align:   TS2DIFF_PACKS -> ALIGNED_BITMAP
TS2DIFF non-aligned: optional floating ENCODING_PREFIX, otherwise no predecessor
```

Producer entries precede consumers, and the authenticated directory fixes all ordinals. The
selector cannot omit an intermediate predecessor. This single-predecessor model expresses every
frozen v1 path for RLE, whole-map Dictionary and TS_2DIFF; a future multi-block dictionary is an
explicitly deferred extension, not a conflict hidden inside the current contract.

## 11. Query requirement and selection contract

`QueryRequirement` is immutable and contains:

```text
time ranges; logical ranges; projected columns;
time/value predicate capabilities; offset; limit;
aggregation kind; deletion/null requirements;
window preceding/following; scan order; leakage mode
```

The input contract is normalized before selection:

| Input | Canonical semantics and default |
| --- | --- |
| Time ranges | sorted, coalesced closed `[min,max]` ranges; empty means unrestricted |
| Logical ranges | sorted, coalesced half-open `[start,end)` page-value ranges; empty means unrestricted |
| Projected columns | canonical measurement commitments; empty means no value output, not “all columns” |
| Predicate capability | `NONE`, `TIME_RANGE`, `AUTHENTICATED_STATS`, `DICTIONARY_ID`, or `REQUIRES_VALUES`; unknown means `REQUIRES_VALUES` |
| Pagination | nonnegative offset and optional positive limit; absent limit is unbounded |
| Aggregation | `NONE`, `COUNT`, `SUM`, `AVG`, `MIN`, or `MAX`, plus whether null/deletion facts affect it |
| Deletion/null requirement | explicit required bitmap/version set; absent never means that deletions may be ignored |
| Window halo | nonnegative preceding/following; both zero in P0, nonzero is P1 conservative widening/fallback |
| Scan order | `ASCENDING` by default or `DESCENDING`; order changes consumption, never stored ordinal identity |
| Leakage mode | must equal the authenticated file/header mode; query input cannot upgrade exposed metadata |

The extractor owns SQL/operator semantics. It must not accept segment ordinals, ciphertext offsets,
dependency IDs or nonce values from a query/user API. Empty projection still includes any time,
bitmap, deletion or aggregate facts needed to prove the result.

`SegmentSelection` contains required data segments, required transitive dependencies, skipped
segments with reason codes, merged physical ranges and fallback reasons. Its cover invariant is:

```text
every logical position that can affect the correct query result is covered,
and every dependency of every covered segment is covered.
```

The output contract is:

| Output | Required property |
| --- | --- |
| Authenticated page records | Every page consulted is named by the verified completed manifest |
| Required data entries | Stable page/segment identity in directory order; a conservative semantic cover |
| Required dependency entries | Complete, acyclic transitive closure, producer before consumer |
| Skipped entries | Authenticated identity plus a stable reason; never skipped from unauthenticated metadata |
| Physical ranges | Sorted/coalesced I/O only; coalescing never merges descriptor, nonce or tag identities |
| Fallback | Stable reason, layout/mode and byte estimate; secure fallback remains authenticated |
| Publication barrier | Header, manifest, page records, directories and all selected ciphertext digests preflighted before first result |

Selection is deterministic for the same authenticated directory, normalized requirement and
policy. Failure produces no `SegmentSelection`; an incomplete dependency closure, unknown
required feature, arithmetic overflow or unauthenticated statistic aborts the query.

Selection stages are:

1. verify crypto header and completed manifest generation;
2. verify selected page headers and directories;
3. derive candidate logical/time ranges from the physical query;
4. include projection, bitmap/deletion, filter, pagination, aggregate and halo dependencies;
5. conservatively widen when statistics/capabilities are insufficient;
6. merge adjacent ciphertext reads without merging authentication identities;
7. preflight ciphertext digests and dependency roots for the entire selection;
8. open segments, adapt to existing columns and execute;
9. publish results only after preflight; any later impossible/implementation failure aborts.

Pagination can skip by authenticated logical/non-null counts only when filters and deletions cannot
change the count. Value filters conservatively read until limit satisfaction. Descending scans
reverse logical consumption, never ordinal/AAD identity. Window halo is P1 until promoted by a
design/test amendment.

Stable fallback reasons include `OLD_FILE`, `UNSUPPORTED_ENCODING`, `CROSS_SEGMENT_COMPRESSION`,
`OPERATOR_REQUIRES_MATERIALIZATION`, `PREDICATE_NOT_INDEXABLE`, `STRICT_MODE_METADATA_HIDDEN`,
`SEGMENT_COST_EXCEEDS_PAGE_COST` and `PROTOTYPE_FORMAT`. Fallback bytes and counts are telemetry;
they contain no key or plaintext.

### 11.1 Outer compression and whole-page decision table

Write-time layout is fixed in the authenticated directory; a reader cannot relabel a stored
whole-page body as selective. The first matching row wins:

| Condition | Writer layout | Reader behavior | Required reason/claim |
| --- | --- | --- | --- |
| Security feature disabled | legacy v3/v4 bytes | existing reader path | Not a secure fallback; Boff must remain byte/path compatible |
| Secure mode, unsupported encoding/type | one `WHOLE_PAGE` segment after legacy outer compression | authenticate, decrypt, decompress and decode whole page | `UNSUPPORTED_ENCODING`; no selective claim |
| Supported encoding, but compressor state/dictionary crosses natural segments | one `WHOLE_PAGE` segment | authenticate/open whole page | `CROSS_SEGMENT_COMPRESSION` |
| Supported encoding and independently resettable per-segment compressor, but cost policy predicts no benefit | one `WHOLE_PAGE` segment | authenticate/open whole page | `SEGMENT_COST_EXCEEDS_PAGE_COST`; decision inputs recorded |
| Supported encoding, exact natural boundaries, compressor disabled | `SEGMENT_CAPABLE`, `compressionId=0` per segment | select dependency-closed cover | Selective claim allowed only when fewer than all data bytes open |
| Supported encoding and approved independently resettable compressor | compress each exact slice independently, then seal | select, open, independently decompress | `SEGMENT_CAPABLE`; compressor/config identical across compared variants |
| Stored segment layout, query/operator cannot consume direct columns | keep stored segment identities; select conservatively, possibly all | verify/open, then materialize | `OPERATOR_REQUIRES_MATERIALIZATION`; not an unauthenticated fallback |
| Stored segment layout, predicate/statistics insufficient | keep stored layout; widen cover, possibly all | verify/open widened set | `PREDICATE_NOT_INDEXABLE` or `STRICT_MODE_METADATA_HIDDEN` |

For every segment-capable page,
`concat(independently decompressed plaintext slices in original ordinal order)` must equal the B0
encoded page byte-for-byte. Per-segment outer compression may change physical compressed size and
must be reported; it cannot be used to redefine the G2 encoded-plaintext invariant.

## 12. Lifecycle state machine

```text
NEW
  -> header forced
  -> epoch reservation forced
  -> ACTIVE (page container + directory pairs)
  -> footer metadata
  -> manifest forced
  -> COMPLETE

COMPLETE
  -> verify manifest + external generation
  -> strip old footer only after recovery state is retained
  -> new generation + new epoch reservation forced
  -> ACTIVE

ACTIVE after crash
  -> authenticate header and every complete epoch record
  -> accept only complete authenticated container boundaries
  -> truncate partial tail
  -> allocate a strictly newer key epoch
  -> ACTIVE or write a recovery manifest
```

| Current durable state | Event | Required durable action before data/nonces are exposed | Result / crash interpretation |
| --- | --- | --- | --- |
| No secure file | create | write and force v1.1 crypto header | `HEADER_FORCED`; no page nonce may yet issue |
| `HEADER_FORCED` | activate writer | append and force `CER1` for generation 1/key epoch 1 | `ACTIVE`; counter range may now issue from one |
| `ACTIVE` | flush page | seal segments, directory and complete ASC1 boundary before advertising page | complete container is recoverable; partial tail is never a page |
| `ACTIVE` | close | write standard metadata, seal/force manifest and completion marker | `COMPLETE`; only this generation is query-visible |
| `COMPLETE` | force append | authenticate header/manifest/external generation; reserve and force generation+epoch before new data | new `ACTIVE`; old epoch/counters never resume |
| `ACTIVE`/incomplete | recover | authenticate complete reservations/containers; truncate only unauthenticated partial tail; reserve `maxEpoch+1` | resumed `ACTIVE` or explicit recovery manifest; every prior complete reservation stays consumed |
| `COMPLETE` | metadata-only rewrap | equal-length header and fixed-size latest reservation replacement in a same-directory staging file; new manifest forced before atomic replace | data/metadata offsets and segment ciphertext unchanged; old and new headers never share key+nonce; unequal length requires rewrite |
| Any complete input | compaction/rewrite/data-key rotation | start a NEW output with new fileId, root DEK and reservation | ciphertext is opened/verified and resealed; never copied under a changed identity |
| Any | counter/epoch exhaustion or ambiguous authenticated tail | none | fail closed with no write continuation |

Compaction/rewrite always starts at NEW with new file identity and root DEK. Repair never invents a
valid tag or silently drops a damaged authenticated page; it reports a data-loss decision to the
caller. CLI inspect can verify structure and report leakage/rollback modes without exposing keys.

## 13. Failure taxonomy

The public error category is stable and localized messages are secondary:

| Category | Meaning |
| --- | --- |
| `MALFORMED_SECURE_FORMAT` | bounded parser, length, varint, overlap or trailing-byte failure |
| `UNSUPPORTED_SECURE_VERSION` | unknown version or required feature |
| `KEY_UNAVAILABLE` | key provider/key ID/unwrap failure without key material disclosure |
| `AUTHENTICATION_FAILED` | header, directory, segment, manifest or wrapped-key authentication |
| `IDENTITY_MISMATCH` | file/chunk/page/column/encoding/type/ordinal disagreement |
| `DEPENDENCY_FAILED` | missing, cyclic, wrong-root or out-of-bounds dependency |
| `MANIFEST_INCOMPLETE` | missing completion marker or uncommitted generation |
| `NONCE_EXHAUSTED` | counter/epoch allocation limit |
| `ROLLBACK_DETECTED` | external generation or internal generation chain mismatch |
| `PROTOTYPE_FORMAT_UNSUPPORTED` | AGCM/PGCM prototype encountered in production mode |

All categories fail closed. Authentication failures are not cached as plaintext, do not retry with
unencrypted decoding and do not include key, nonce secrets or decrypted bytes in messages.

## 14. Leakage modes

`STRICT` encrypts directory contents and statistics. It exposes file length, chunk/page/container
boundaries, directory ciphertext length, segment count, ciphertext offsets/lengths, read timing and
result size.

`PERFORMANCE` additionally exposes verified directory plaintext: logical ranges/counts, approved
time min/max, offsets/lengths, encoding/type/compressor and approved aggregate statistics. It does
not expose plaintext values, dictionary entries or keys. Reports never combine the two modes.

Neither mode protects JVM/OS memory, access pattern, I/O timing, query selectivity, result size,
schema already exposed elsewhere by TsFile, or whole-file rollback without an external generation
source.

## 15. Required implementation package boundaries

The common security package is `org.apache.tsfile.encrypt.segment` and contains context,
descriptor, encrypted/verified types, AAD, key derivation, nonce allocation, codec, directory,
manifest and selector primitives. It contains no TS_2DIFF-, RLE- or Dictionary-specific fields.

Encoding-specific parsing/adaptation is under `org.apache.tsfile.encoding.segment`. Writer/reader
integration owns page/chunk ordinals and file context. IoTDB execution receives only query hints,
existing columns, fallback telemetry and abort state; it does not import crypto primitives.
