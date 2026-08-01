# M3 TS_2DIFF adapter implementation evidence

Status: **ADAPTER COMPLETE; SYSTEM INTEGRATION REMAINS M6/M7**  
Design: `CCDB-AS-1.0`, `DA-001`, `DA-002`  
Date: 2026-07-28

`Ts2DiffSegmentAdapter` parses exact restart-pack boundaries for INT32, DATE, INT64, TIMESTAMP,
FLOAT and DOUBLE. The stored prefix/bitmap/pack slices concatenate byte-for-byte to the existing
encoder output. Time packs carry authenticated min/max, aligned bitmaps and floating-point metadata
are dependency objects, and the generic selector includes their transitive closure automatically.

Selected packs enter the existing direct-column decoder only as `VerifiedCompressedSegment`.
Uniform packs remain `DeltaEncodedColumn`; mixed floating-point raw-bit/scale cases materialize only
the affected pack. SUM and AVG evidence runs on the retained delta column.

The independent PGCM protocol and `Ts2DiffPackAead` implementation were deleted. `PGCM` magic is
reject-only. The older whole-page `AGCM` form remains default-disabled and is available only through
the explicit prototype migration/test guard.

The real encoder revealed that `BLOCK_DEFAULT_SIZE=128` is residual capacity, so a full pack has 129
logical values. `DA-002_TS2DIFF_LOGICAL_PACK_COUNT.md` records this design amendment and its RLE and
Dictionary non-impact review.

Focused adapter tests passed twice with 5/5. The broader writer/reader/common regression passed
twice with 52/52. After M4 was added, the combined M3/M4/security run passed twice with 31/31:

```bash
mvn -Pwith-java -pl :tsfile -am \
  -Dspotless.check.skip=true -Dcheckstyle.skip=true \
  -Dtest=RleSegmentAdapterTest,Ts2DiffSegmentAdapterTest,AesGcmTest,AuthenticatedSegmentCodecTest,AuthenticatedSegmentContainerCodecTest \
  -Dsurefire.failIfNoSpecifiedTests=false test
```

This closes the M3 adapter exit criteria. It does not claim that the CCDB-AS container is already
the persisted TsFile v5 page representation; that writer/reader and lifecycle work remains M6/M7.
