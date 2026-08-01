# CCDB-AS-1.0 key lifecycle operations

Status: IMPLEMENTED POLICY, M7 EVIDENCE IN PROGRESS  
Updated: 2026-07-28

This document separates master-key rewrap from data-key rotation. They are different operations
and must not be substituted for one another.

## Key roles

- The configured master key encrypts only the wrapped root-DEK record. It never encrypts a page.
- Each new authenticated TsFile receives a random root DEK and file identity.
- Header, reservation, manifest, directory and segment keys are purpose-separated from the root
  DEK. A key epoch and nonce counter identify each use within its purpose domain.
- Closing `AuthenticatedTsFileConfig` destroys its owned master-key copy. Key material is not
  emitted by the inspector, telemetry, logs or exceptions.

## New file and append

1. Create the file with a fresh file identity, root DEK and epoch-one reservation.
2. Force the early crypto header and reservation before page ciphertext can be committed.
3. Close by forcing a complete authenticated manifest.
4. Before append, verify the last complete manifest and persist a fresh key epoch/nonce domain.
5. If append does not reach a complete new manifest, restore the prior committed bytes. Never
   resume from a counter that may already have been consumed.

## Master-key rotation: metadata-only root-DEK rewrap

Use `AuthenticatedTsFileKeyRewrapper.rewrap` when only the external master/KMS key changes. The
operation verifies the source, writes a same-directory staging file, increments the header,
data-key and manifest epochs, replaces the latest fixed-offset reservation, and atomically replaces
the target. Existing page ciphertext and its offsets remain byte-identical. The old master key must
not open the installed file after the operation.

## Data-key rotation: authenticated full rewrite

Changing page/segment data keys requires `AuthenticatedTsFileRewriter.rewriteAtomically`; an
in-place ciphertext copy is forbidden because the new file identity and key domains change AAD and
nonce ownership.

Operational sequence:

1. Supply every source with its current key configuration and a target configuration containing
   the replacement master/KMS key and required external generation.
2. The rewriter strictly authenticates every source before the logical-copy callback may publish
   target data.
3. The target writer creates a fresh file identity, random root DEK, epoch-one reservation and new
   page ciphertext.
4. The target is strictly inspected, including manifest and nonce audit, before atomic install.
5. Retire the old file/master key only after application-level row/count checks and the returned
   inspector report both succeed.

`testAtomicRewriteCreatesFreshFileIdentity` and
`testMultiSourceCompactionRewritesLogicalDataUnderFreshIdentity` exercise this workflow. An
interrupted rewrite leaves the prior committed target untouched.

## Current boundary

The v1 format does not expose an operator-managed multi-epoch data-key table. Root-DEK rewrap is
metadata-only; page data-key rotation is a full authenticated rewrite. Whole-file rollback still
requires an external trusted generation or witness, and process memory/access patterns remain
outside the threat model.
