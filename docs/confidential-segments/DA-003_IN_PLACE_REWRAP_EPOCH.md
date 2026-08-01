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

# Design Amendment DA-003: in-place rewrap epoch replacement

Status: APPROVED for M7 implementation  
Applies to: `CCDB-AS-1.0`, metadata-only root-DEK rewrap  
Date: 2026-07-28

## Problem

DA-001 requires a fresh header authentication key epoch and a new completed manifest for every
metadata-only root-DEK rewrap. The first implementation inserted a new `CER1` immediately before
the standard TsFile metadata. That shifted the metadata block while its metadata-index nodes still
contained their original absolute file offsets. Authentication succeeded, but ordinary metadata
navigation used stale offsets and failed.

Rewriting those offsets would make the operation metadata-semantic rather than metadata-only and
would enlarge its failure surface. Reusing the prior manifest key and nonce is also forbidden.

## Decision

A metadata-only rewrap uses a same-directory staging file and atomically replaces the target only
after the new tail is forced. It performs these fixed operations:

1. authenticate the old header, every page, standard metadata and completed manifest;
2. write an equal-length header with `headerKeyEpoch + 1` and the replacement root-DEK wrap;
3. locate the exact authenticated bytes of the latest fixed-size `CER1` record;
4. replace that record at the same offset with generation `g + 1`, key epoch `k + 1`, the same
   nonce domain and `previousManifestRoot = root(manifest_g)`;
5. keep every page body, page offset, chunk byte and standard-metadata byte unchanged;
6. truncate only the old `AMF1` tail, then seal and force `manifest_(g+1)` under key epoch `k + 1`;
7. atomically replace the original file.

The replacement reservation authenticates under `K(RESERVATION, k + 1)`. Reusing the 32-bit nonce
domain is safe because reservation, manifest and future segment nonces use keys derived with the
new key epoch. Counter zero remains reservation-only and the manifest starts at counter one.

Replacing epoch `k` means readers can observe an authenticated jump from an earlier persisted
epoch to `k + 1`. Missing historical key epochs inherit the replacement record's nonce domain.
This is sufficient to open already committed page descriptors from epoch `k`; the replacement
record, manifest generation/root link and every page tag authenticate the mapping. A normal append
still persists a new record with a fresh random nonce domain and does not use this rule.

## Invariants and failure behavior

- Header length and `CER1` record length must remain unchanged.
- Standard metadata offset, length, digest and bytes remain unchanged.
- Every old page ciphertext range remains byte-for-byte unchanged.
- The new manifest generation, header key epoch and data key epoch strictly increase.
- Old master-key material no longer opens the committed target.
- Any failure before the atomic move deletes the staging file and leaves the old target intact.
- Rewrap after append and repeated rewrap are supported by the same authenticated epoch-gap rule.
- Exhausted epochs, ambiguous/missing latest reservation bytes or unsupported atomic move fail
  closed.

This amendment changes no segment descriptor, AAD, adapter, directory or compressed payload
format. It closes the M7 metadata-offset and nonce-lifecycle issue without moving authenticated
data.
