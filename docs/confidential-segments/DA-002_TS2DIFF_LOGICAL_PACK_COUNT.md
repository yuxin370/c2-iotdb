# DA-002: TS_2DIFF logical pack count

- Status: APPROVED
- Date: 2026-07-28
- Affects: CCDB-AS-1.0 section 10.3 and TS_2DIFF adapter validation only
- Does not change: descriptor/AAD bytes, key/nonce rules, directory/manifest formats, RLE mapping,
  Dictionary mapping, query cover invariant, or G1--G4 definitions

## Discovery

`DeltaBinaryEncoder.BLOCK_DEFAULT_SIZE` is the capacity of the delta/residual buffer, not the
logical value count. A serialized pack contains one restart `firstValue` plus `residualCount`
residuals. The current default full pack therefore contains 129 logical values when
`residualCount == 128`; a final partial pack contains `residualCount + 1` values.

The frozen wording "one 128-value pack" was inconsistent with the imported B0 encoder. Changing
the encoder to force 128 logical values would change the encoded plaintext and violate G2.

## Decision

CCDB-AS-1.0 preserves the exact B0 pack boundary. The authenticated descriptor's
`logicalCount` is checked as:

```text
logicalCount = residualCount + 1
```

The default segment policy starts with one complete natural pack, which is up to 129 logical
values for the current default encoder. Policy may coalesce adjacent complete packs without
changing bytes. The adapter rejects negative counts, `residualCount + 1` overflow, invalid widths,
and bounded-length overflow.

## Cross-encoding review

- RLE uses run/package counts and is unaffected.
- Dictionary IDs use the RLE mapping and are unaffected.
- The generic descriptor already defines `logicalCount` independently of encoding internals and
  requires no format change.
- Selection remains a conservative logical/time-range intersection over authenticated descriptor
  fields.

This amendment corrects a factual mapping error; it does not introduce a TS_2DIFF field into the
common secure package.
