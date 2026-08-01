# M5 Dictionary adapter implementation evidence

Status: **ADAPTER COMPLETE; SYSTEM INTEGRATION REMAINS M6/M7**  
Design: `CCDB-AS-1.0` whole-map v1  
Date: 2026-07-28

`DictionarySegmentAdapter` preserves the existing bytes as four possible authenticated layers:

```text
DICT_IDS -> ENCODING_PREFIX -> DICT_VALUES -> ALIGNED_BITMAP (when aligned)
```

`DICT_VALUES` is the frozen version-1 whole map, including canonical signed-varint entry count,
canonical entry lengths and exact entry bytes. `ENCODING_PREFIX` is the exact RLE ID package length
and bit-width. `DICT_IDS` reuses the M4 complete-run parser and grouping policy. The dependency chain
therefore binds each ID segment transitively to both its bit-width and dictionary root without
adding an encoding-specific field to the common descriptor.

TEXT and STRING, aligned and non-aligned, use the same container path. Selected repeated IDs become
`RunLengthEncodedColumn`; packed IDs become bounds-checked `DictionaryColumn` and are compacted with
an explicit ID remap. Missing or out-of-range entries fail closed and are never interpreted as null.
The first version intentionally loads the authenticated whole map for value output, as permitted by
the frozen design; entry-block selection remains an optional later representation under the same
dependency contract.

COUNT/position-only work reads the logical count from the authenticated directory with an empty
segment selection. Its test records zero `SEGMENT_OPENED` events, so neither `DICT_VALUES` nor
`DICT_IDS` is decrypted.

`DictionarySegmentAdapterTest` passed twice with 5/5. It covers logical range selection and
transitive dependency closure, direct RLE/Dictionary columns, TEXT/STRING, aligned row mapping,
COUNT without segment opens, dictionary replacement/reorder root mismatch, missing dependency,
descriptor/root and ciphertext tamper, ID overflow, non-canonical map varints and truncation.

This closes the M5 whole-map adapter exit criteria. Page persistence and query-operator integration
remain M6/M7, and optional entry blocks are not claimed.
