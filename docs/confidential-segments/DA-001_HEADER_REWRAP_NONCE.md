# Design Amendment DA-001: header rewrap key epoch

Status: APPROVED for M2 implementation  
Applies to: `CCDB-AS-1.0`, `CryptoHeaderV1` only  
Date: 2026-07-28

## Problem

The frozen 1.0 text required `CryptoHeaderV1` to use `headerNonceDomain || 0`, but did not encode a
header nonce domain or key epoch. It also required metadata-only root-DEK rewrap to recompute the
header tag without changing the root DEK. That combination can authenticate different AAD under
the same AES-GCM key and nonce. It is therefore unsafe and is blocking, not an implementation
detail.

## Decision

`CryptoHeaderV1` minor version is `1`. A canonical unsigned `headerKeyEpoch` field is inserted
after `optionalFlags`. It starts at one, strictly increases for every metadata-only rewrap and must
never wrap or be reused for a different canonical header.

The header authentication key is:

```text
HKDF-Expand(PRK, "CCDB-AS-1.0/header" || u32(headerKeyEpoch), 32)
```

The header nonce is the fixed, purpose-separated value:

```text
u32(ASCII("HDR1")) || u64(0)
```

Nonce reuse across header revisions is safe because every revision has a distinct derived key.
The first header uses epoch one. Metadata-only rewrap writes and forces a complete new header and
manifest using `headerKeyEpoch + 1`; exhaustion fails closed. Readers reject header minor zero for
production secure files because it cannot prove rewrap-safe lifecycle semantics.

The immutable key-wrap context now binds `headerKeyEpoch` as its generation field. File identity,
file epoch, key-id digest and all wrapped/provider bytes remain authenticated as previously frozen.

## Compatibility and impact audit

- Segment descriptor, segment AAD, directory, dependency and adapter formats do not change.
- RLE, Dictionary and TS_2DIFF mappings are unchanged.
- No production file using the old header layout exists; AGCM/PGCM prototypes remain explicitly
  unsupported as production authenticated-segment files.
- A header rewrap crash is resolved by the authenticated completed manifest. A header revision
  without its matching completed manifest is not exposed as a committed generation.
- Golden vectors and negative parser cases must use header version 1.1 and test key-epoch changes.

This amendment is part of the M1 design ledger and is required for M2; it does not reopen unrelated
format decisions.
