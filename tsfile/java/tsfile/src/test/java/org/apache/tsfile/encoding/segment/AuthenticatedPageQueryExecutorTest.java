/*
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements.  See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership.  The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */

package org.apache.tsfile.encoding.segment;

import org.apache.tsfile.block.column.Column;
import org.apache.tsfile.common.conf.TSFileConfig;
import org.apache.tsfile.encoding.encoder.DeltaBinaryEncoder;
import org.apache.tsfile.encoding.encoder.DictionaryEncoder;
import org.apache.tsfile.encoding.encoder.IntRleEncoder;
import org.apache.tsfile.encoding.encoder.LongRleEncoder;
import org.apache.tsfile.encrypt.segment.AuthenticatedQueryExecutionMode;
import org.apache.tsfile.encrypt.segment.AuthenticatedSegmentContainer;
import org.apache.tsfile.encrypt.segment.AuthenticatedSegmentContainerCodec;
import org.apache.tsfile.encrypt.segment.EncryptedSegment;
import org.apache.tsfile.encrypt.segment.FileCryptoContext;
import org.apache.tsfile.encrypt.segment.InMemorySecureTelemetry;
import org.apache.tsfile.encrypt.segment.LeakageMode;
import org.apache.tsfile.encrypt.segment.NonceAllocator;
import org.apache.tsfile.encrypt.segment.PageIdentity;
import org.apache.tsfile.encrypt.segment.QueryRequirement;
import org.apache.tsfile.encrypt.segment.SecureFormatError;
import org.apache.tsfile.encrypt.segment.SecureFormatException;
import org.apache.tsfile.encrypt.segment.SecureTelemetry;
import org.apache.tsfile.encrypt.segment.SegmentDescriptor;
import org.apache.tsfile.encrypt.segment.SegmentKind;
import org.apache.tsfile.encrypt.segment.SegmentSelection;
import org.apache.tsfile.encrypt.segment.VerifiedCompressedSegment;
import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.file.metadata.enums.TSEncoding;
import org.apache.tsfile.read.common.block.column.DictionaryColumn;
import org.apache.tsfile.read.common.block.column.SegmentedColumnBuilder;
import org.apache.tsfile.read.telemetry.QueryExecutionTelemetry;
import org.apache.tsfile.utils.Binary;
import org.apache.tsfile.utils.ReadWriteForEncodingUtils;

import org.junit.Test;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

public class AuthenticatedPageQueryExecutorTest {

  private static final byte[] FILE_ID = hex("60112233445566778899aabbccddeeff");
  private static final byte[] ROOT_DEK =
      hex("600102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
  private static final byte[] MEASUREMENT = repeated(32, (byte) 0x6D);
  private static final long FILE_EPOCH = 109;
  private static final int KEY_EPOCH = 1;
  private static final int NONCE_DOMAIN = 0x4d360001;

  @Test
  public void testEncodedRangesOutliveVerificationAndCryptoContext() throws Exception {
    int[] values = new int[128];
    for (int i = 0; i < values.length; i++) values[i] = i / 16;
    PageIdentity identity = identity(5, 0);
    RleSegmentAdapter adapter = new RleSegmentAdapter(TSDataType.INT32, false, false);
    EncodingAnalysis analysis =
        adapter.analyze(
            ByteBuffer.wrap(encodeRleInt(values)), identity, SegmentPolicy.oneNaturalUnit());
    Column range;
    try (FileCryptoContext context = context(null)) {
      AuthenticatedEncodingPageCodec codec = new AuthenticatedEncodingPageCodec(context);
      AuthenticatedSegmentContainer container =
          codec.open(
              seal(
                  codec,
                  analysis,
                  identity,
                  TSEncoding.RLE,
                  TSDataType.INT32,
                  6000,
                  LeakageMode.STRICT),
              identity);
      Column verified =
          new AuthenticatedPageQueryExecutor(context)
              .execute(container, QueryIntent.builder(0).build(), adapter, TSDataType.INT32)
              .getColumn();
      SegmentedColumnBuilder builder = new SegmentedColumnBuilder(null, 1, TSDataType.INT32);
      builder.appendRange(verified, 21, 70);
      range = builder.build();
    }
    assertEquals(70, range.getPositionCount());
    for (int i = 0; i < range.getPositionCount(); i++)
      assertEquals(values[i + 21], range.getInt(i));
  }

  @Test
  public void testWholePageTelemetrySeparatesDecompressionAndColumnConstruction() throws Exception {
    int[] values = new int[512];
    for (int i = 0; i < values.length; i++) {
      values[i] = i / 20;
    }
    byte[] encoded = encodeRleInt(values);
    byte[] compressed =
        org.apache.tsfile.compress.ICompressor.getCompressor(
                org.apache.tsfile.file.metadata.enums.CompressionType.SNAPPY)
            .compress(encoded);
    EncodingAnalysis analysis =
        new EncodingAnalysis(
            ByteBuffer.wrap(compressed),
            java.util.Collections.singletonList(
                new PlaintextSegmentSpec(
                    SegmentKind.WHOLE_PAGE,
                    ByteBuffer.wrap(compressed),
                    0,
                    values.length,
                    false,
                    0,
                    0,
                    0,
                    0,
                    null)),
            java.util.Collections.emptyList(),
            values.length,
            false,
            0,
            0);
    long[] counts = new long[4];
    QueryExecutionTelemetry metrics =
        new QueryExecutionTelemetry() {
          @Override
          public void recordOuterDecompression(long input, long output, long nanos) {
            counts[0]++;
            counts[1] += input;
            counts[2] += output;
          }

          @Override
          public void recordCompColumnConstruction(long bytes, long nanos) {
            assertEquals(1, counts[0]);
            assertTrue(bytes > 0);
            counts[3]++;
          }
        };
    PageIdentity identity = identity(8, 0);
    try (FileCryptoContext context = context(new InMemorySecureTelemetry())) {
      AuthenticatedEncodingPageCodec codec = new AuthenticatedEncodingPageCodec(context);
      ByteBuffer sealed =
          codec
              .seal(
                  analysis,
                  identity,
                  new NonceAllocator(KEY_EPOCH, NONCE_DOMAIN, 12_000, 13_000),
                  Byte.toUnsignedInt(TSEncoding.RLE.serialize()),
                  Byte.toUnsignedInt(TSDataType.INT32.getType()),
                  Byte.toUnsignedInt(
                      org.apache.tsfile.file.metadata.enums.CompressionType.SNAPPY.serialize()),
                  0,
                  LeakageMode.STRICT)
              .getContainer();
      AuthenticatedSegmentContainer container = codec.open(sealed, identity);
      Column column;
      try (VerifiedWholePage page = codec.openWholePage(container, encoded.length, metrics)) {
        column = page.readColumn(QueryIntent.builder(0).build(), TSDataType.INT32);
      }
      assertArrayEquals(new long[] {1, compressed.length, encoded.length, 1}, counts);
      assertEquals(values.length, column.getPositionCount());
      for (int i = 0; i < values.length; i++) {
        assertEquals(values[i], column.getInt(i));
      }
    }
  }

  @Test
  public void testDisjointRangesCrossSegmentBoundariesWithAllAndSelectiveReads() throws Exception {
    int[] values = new int[512];
    for (int i = 0; i < values.length; i++) {
      values[i] = i / 20;
    }
    PageIdentity identity = identity(8, 0);
    RleSegmentAdapter adapter = new RleSegmentAdapter(TSDataType.INT32, false, false);
    EncodingAnalysis analysis =
        adapter.analyze(
            ByteBuffer.wrap(encodeRleInt(values)), identity, SegmentPolicy.oneNaturalUnit());
    int[][] ranges = {{0, 7}, {18, 43}, {80, 99}, {190, 225}, {499, 512}};
    QueryIntent.Builder intent = QueryIntent.builder(0);
    // The extractor normalizes caller order before cropping encoded columns.
    for (int i = ranges.length - 1; i >= 0; i--) {
      intent.addLogicalRange(ranges[i][0], ranges[i][1]);
    }
    try (FileCryptoContext context = context(new InMemorySecureTelemetry())) {
      AuthenticatedEncodingPageCodec codec = new AuthenticatedEncodingPageCodec(context);
      ByteBuffer sealed =
          seal(
              codec,
              analysis,
              identity,
              TSEncoding.RLE,
              TSDataType.INT32,
              12_000,
              LeakageMode.STRICT);
      int directoryLength = directoryLength(sealed);
      AuthenticatedPageQueryExecutor executor =
          new AuthenticatedPageQueryExecutor(context, SecureTelemetry.NONE);
      for (AuthenticatedQueryExecutionMode mode :
          new AuthenticatedQueryExecutionMode[] {
            AuthenticatedQueryExecutionMode.SEGMENT_AEAD_ALL,
            AuthenticatedQueryExecutionMode.SEGMENT_AEAD_SELECTIVE
          }) {
        AuthenticatedSegmentContainer container =
            sparseContainer(codec, sealed, identity, directoryLength);
        AuthenticatedPageQueryExecutor.QueryResult result =
            executor.executeSegmented(
                container,
                intent.build(),
                adapter,
                TSDataType.INT32,
                selection -> install(codec, sealed, directoryLength, container, selection),
                mode,
                QueryExecutionTelemetry.NONE);
        int output = 0;
        long[] positions = result.getLogicalPositions();
        for (int[] range : ranges) {
          for (int position = range[0]; position < range[1]; position++) {
            assertEquals(position, positions[output]);
            assertEquals(values[position], result.getColumn().getInt(output++));
          }
        }
        assertEquals(output, result.getColumn().getPositionCount());
      }
    }
  }

  @Test
  public void testAllAndSelectiveUseTheSameSegmentedCiphertextLayout() throws Exception {
    int[] values = new int[512];
    for (int i = 0; i < values.length; i++) {
      values[i] = i / 20;
    }
    PageIdentity identity = identity(8, 0);
    RleSegmentAdapter adapter = new RleSegmentAdapter(TSDataType.INT32, false, false);
    EncodingAnalysis analysis =
        adapter.analyze(
            ByteBuffer.wrap(encodeRleInt(values)), identity, SegmentPolicy.oneNaturalUnit());
    assertTrue(dataSegmentCount(analysis) > 2);

    try (FileCryptoContext context = context(new InMemorySecureTelemetry())) {
      AuthenticatedEncodingPageCodec codec = new AuthenticatedEncodingPageCodec(context);
      ByteBuffer sealed =
          seal(
              codec,
              analysis,
              identity,
              TSEncoding.RLE,
              TSDataType.INT32,
              12_000,
              LeakageMode.STRICT);
      int directoryLength = directoryLength(sealed);
      AuthenticatedSegmentContainer allContainer =
          sparseContainer(codec, sealed, identity, directoryLength);
      AuthenticatedSegmentContainer selectiveContainer =
          sparseContainer(codec, sealed, identity, directoryLength);
      QueryIntent intent = QueryIntent.builder(0).addLogicalRange(80, 112).build();
      AuthenticatedPageQueryExecutor executor =
          new AuthenticatedPageQueryExecutor(context, SecureTelemetry.NONE);

      AuthenticatedPageQueryExecutor.QueryResult all =
          executor.executeSegmented(
              allContainer,
              intent,
              adapter,
              TSDataType.INT32,
              selection -> install(codec, sealed, directoryLength, allContainer, selection),
              AuthenticatedQueryExecutionMode.SEGMENT_AEAD_ALL,
              QueryExecutionTelemetry.NONE);
      AuthenticatedPageQueryExecutor.QueryResult selective =
          executor.executeSegmented(
              selectiveContainer,
              intent,
              adapter,
              TSDataType.INT32,
              selection -> install(codec, sealed, directoryLength, selectiveContainer, selection),
              AuthenticatedQueryExecutionMode.SEGMENT_AEAD_SELECTIVE,
              QueryExecutionTelemetry.NONE);

      assertArrayEquals(all.getLogicalPositions(), selective.getLogicalPositions());
      assertEquals(all.getColumn().getPositionCount(), selective.getColumn().getPositionCount());
      for (int i = 0; i < all.getColumn().getPositionCount(); i++) {
        assertEquals(all.getColumn().getInt(i), selective.getColumn().getInt(i));
      }
      assertTrue(allContainer.hasAllSegments());
      assertTrue(selectiveContainer.getLoadedSegmentCount() < allContainer.getLoadedSegmentCount());
      assertEquals(
          allContainer.getDirectory().getEntries().size(),
          all.getSelection().getSelectedEntries().size());
      assertTrue(
          selective.getSelection().getSelectedEntries().size()
              < all.getSelection().getSelectedEntries().size());
      assertTrue(
          selective.getAuthenticatedCiphertextBytes() < all.getAuthenticatedCiphertextBytes());
    }
  }

  @Test
  public void testNonAlignedStreamRolesDoNotOpenTheOtherEncodedStream() throws Exception {
    long[] timestamps = new long[256];
    int[] values = new int[256];
    for (int i = 0; i < timestamps.length; i++) {
      timestamps[i] = 10_000 + i;
      values[i] = i / 16;
    }
    byte[] time = encodeRleLong(timestamps);
    byte[] value = encodeRleInt(values);
    ByteArrayOutputStream page = new ByteArrayOutputStream();
    ReadWriteForEncodingUtils.writeUnsignedVarInt(time.length, page);
    page.write(time);
    page.write(value);

    PageIdentity identity = identity(9, 0);
    SegmentPolicy policy =
        new SegmentPolicy(
            Integer.MAX_VALUE,
            SegmentPolicy.MIN_TARGET_SEGMENT_BYTES,
            32,
            SegmentPolicy.DEFAULT_MAX_PAGE_BYTES,
            SegmentPolicy.DEFAULT_MAX_LOGICAL_POSITIONS);
    NonAlignedPageSegmentAdapter pageAdapter =
        new NonAlignedPageSegmentAdapter(TSEncoding.RLE, TSEncoding.RLE, TSDataType.INT32);
    EncodingAnalysis analysis =
        pageAdapter.analyze(ByteBuffer.wrap(page.toByteArray()), identity, policy);

    try (FileCryptoContext context = context(new InMemorySecureTelemetry())) {
      AuthenticatedEncodingPageCodec codec = new AuthenticatedEncodingPageCodec(context);
      AuthenticatedSegmentContainer container =
          codec.open(
              seal(
                  codec,
                  analysis,
                  identity,
                  TSEncoding.RLE,
                  TSDataType.INT32,
                  14_000,
                  LeakageMode.STRICT),
              identity);
      AuthenticatedPageQueryExecutor executor =
          new AuthenticatedPageQueryExecutor(context, SecureTelemetry.NONE);
      QueryIntent timeIntent =
          QueryIntent.builder(0)
              .timeColumn()
              .segmentFeatureFlags(
                  SegmentDescriptor.STREAM_ROLE_MASK, SegmentDescriptor.STREAM_ROLE_TIME)
              .addTimeRange(10_064, 10_095)
              .build();
      AuthenticatedPageQueryExecutor.QueryResult selectedTime =
          executor.execute(
              container,
              timeIntent,
              new RleSegmentAdapter(TSDataType.INT64, false, true),
              TSDataType.TIMESTAMP);

      assertEquals(32, selectedTime.getCount());
      assertTrue(
          selectedTime.getSelection().getSelectedEntries().size()
              < container.getDirectory().getEntries().size());
      for (org.apache.tsfile.encrypt.segment.SegmentDirectory.Entry entry :
          selectedTime.getSelection().getSelectedEntries()) {
        int role = entry.getDescriptor().getFeatureFlags() & SegmentDescriptor.STREAM_ROLE_MASK;
        assertEquals(SegmentDescriptor.STREAM_ROLE_TIME, role);
      }

      QueryIntent valueIntent =
          QueryIntent.builder(0)
              .segmentFeatureFlags(
                  SegmentDescriptor.STREAM_ROLE_MASK, SegmentDescriptor.STREAM_ROLE_VALUE)
              .build()
              .restrictToLogicalRanges(selectedTime.getLogicalPositionRanges());
      AuthenticatedPageQueryExecutor.QueryResult selectedValue =
          executor.execute(
              container,
              valueIntent,
              new RleSegmentAdapter(TSDataType.INT32, false, false),
              TSDataType.INT32);
      assertEquals(32, selectedValue.getCount());
      assertTrue(
          selectedValue.getSelection().getSelectedEntries().size()
              < container.getDirectory().getEntries().size());
      for (org.apache.tsfile.encrypt.segment.SegmentDirectory.Entry entry :
          selectedValue.getSelection().getSelectedEntries()) {
        assertEquals(
            SegmentDescriptor.STREAM_ROLE_VALUE,
            entry.getDescriptor().getFeatureFlags() & SegmentDescriptor.STREAM_ROLE_MASK);
      }
      assertEquals(4, selectedValue.getColumn().getInt(0));
      assertEquals(5, selectedValue.getColumn().getInt(31));
    }
  }

  @Test
  public void testCoveredTimeRangePreservesDeletionPaginationAndBoundaryFiltering()
      throws Exception {
    long[] timestamps = {100, 110, 120, 130, 140, 150};
    PageIdentity identity = identity(0, 0);
    Ts2DiffSegmentAdapter adapter = new Ts2DiffSegmentAdapter(TSDataType.TIMESTAMP, false, true);
    EncodingAnalysis analysis =
        adapter.analyze(
            ByteBuffer.wrap(encodeDeltaLong(timestamps)), identity, SegmentPolicy.oneNaturalUnit());

    try (FileCryptoContext context = context(new InMemorySecureTelemetry())) {
      AuthenticatedEncodingPageCodec codec = new AuthenticatedEncodingPageCodec(context);
      AuthenticatedSegmentContainer container =
          codec.open(
              seal(
                  codec,
                  analysis,
                  identity,
                  TSEncoding.TS_2DIFF,
                  TSDataType.TIMESTAMP,
                  17_000,
                  LeakageMode.STRICT),
              identity);
      AuthenticatedPageQueryExecutor executor = new AuthenticatedPageQueryExecutor(context);
      AuthenticatedPageQueryExecutor.QueryResult covered =
          executor.execute(
              container,
              QueryIntent.builder(0)
                  .timeColumn()
                  .addTimeRange(99, 151)
                  .addLogicalRange(1, 6)
                  .addDeletionRange(3, 4)
                  .pagination(1, 2)
                  .build(),
              adapter,
              TSDataType.TIMESTAMP);
      assertArrayEquals(new long[] {2, 4}, covered.getLogicalPositions());
      assertEquals(120, covered.getColumn().getLong(0));
      assertEquals(140, covered.getColumn().getLong(1));

      AuthenticatedPageQueryExecutor.QueryResult boundary =
          executor.execute(
              container,
              QueryIntent.builder(0).timeColumn().addTimeRange(110, 120).build(),
              adapter,
              TSDataType.TIMESTAMP);
      assertArrayEquals(new long[] {1, 2}, boundary.getLogicalPositions());

      AuthenticatedPageQueryExecutor.QueryResult disjoint =
          executor.execute(
              container,
              QueryIntent.builder(0)
                  .timeColumn()
                  .addTimeRange(100, 110)
                  .addTimeRange(140, 150)
                  .build(),
              adapter,
              TSDataType.TIMESTAMP);
      assertArrayEquals(new long[] {0, 1, 4, 5}, disjoint.getLogicalPositions());
    }
  }

  @Test
  public void testTimeFilterDeletionDescendingPaginationAndMultiSegmentCover() throws Exception {
    long[] timestamps = new long[390];
    for (int i = 0; i < timestamps.length; i++) {
      timestamps[i] = 1_000 + i * 10L;
    }
    PageIdentity identity = identity(0, 0);
    Ts2DiffSegmentAdapter adapter = new Ts2DiffSegmentAdapter(TSDataType.TIMESTAMP, false, true);
    EncodingAnalysis analysis =
        adapter.analyze(
            ByteBuffer.wrap(encodeDeltaLong(timestamps)), identity, SegmentPolicy.oneNaturalUnit());
    assertTrue(dataSegmentCount(analysis) >= 3);

    InMemorySecureTelemetry telemetry = new InMemorySecureTelemetry();
    try (FileCryptoContext context = context(telemetry)) {
      AuthenticatedEncodingPageCodec codec = new AuthenticatedEncodingPageCodec(context);
      AuthenticatedSegmentContainer container =
          codec.open(
              seal(
                  codec,
                  analysis,
                  identity,
                  TSEncoding.TS_2DIFF,
                  TSDataType.TIMESTAMP,
                  1_000,
                  LeakageMode.STRICT),
              identity);
      QueryIntent intent =
          QueryIntent.builder(0)
              .timeColumn()
              .addLogicalRange(50, 350)
              .addDeletionRange(210, 220)
              .addTimeRange(2_500, 2_700)
              .scanOrder(QueryIntent.ScanOrder.DESCENDING)
              .pagination(2, 5)
              .build();
      AuthenticatedPageQueryExecutor.QueryResult result =
          new AuthenticatedPageQueryExecutor(context, telemetry)
              .execute(container, intent, adapter, TSDataType.TIMESTAMP);

      assertTrue(result.isCommitted());
      assertArrayEquals(new long[] {168, 167, 166, 165, 164}, result.getLogicalPositions());
      assertEquals(1, result.getLogicalPositionRanges().getRunCount());
      long[] actualTimestamps = new long[result.getColumn().getPositionCount()];
      for (int i = 0; i < actualTimestamps.length; i++) {
        actualTimestamps[i] = result.getColumn().getLong(i);
      }
      assertArrayEquals(new long[] {2_680, 2_670, 2_660, 2_650, 2_640}, actualTimestamps);
      assertEquals(5, result.getCount());
      assertNotNull(result.getSelection());
      assertTrue(result.getSelection().getSkippedEntries().size() >= 2);
      assertEquals(1, telemetry.snapshot().getObjectCount(SecureTelemetry.Event.QUERY_COMMITTED));
    }
  }

  @Test
  public void testAlignedTwoPhaseRehydratesNullsAndReusesBitmapAuthentication() throws Exception {
    int rowCount = 32;
    byte[] bitmap = new byte[rowCount / Byte.SIZE];
    List<Integer> values = new ArrayList<>();
    for (int row = 0; row < rowCount; row++) {
      if (row % 4 != 0) {
        bitmap[row / Byte.SIZE] |= (byte) (0x80 >>> (row % Byte.SIZE));
        values.add(row * 10);
      }
    }
    int[] nonNull = values.stream().mapToInt(Integer::intValue).toArray();
    byte[] encoded = alignedPage(rowCount, bitmap, encodeRleInt(nonNull));
    PageIdentity identity = identity(1, 3);
    RleSegmentAdapter adapter = new RleSegmentAdapter(TSDataType.INT32, true, false);
    EncodingAnalysis analysis =
        adapter.analyze(ByteBuffer.wrap(encoded), identity, SegmentPolicy.oneNaturalUnit());

    InMemorySecureTelemetry telemetry = new InMemorySecureTelemetry();
    try (FileCryptoContext context = context(telemetry)) {
      AuthenticatedEncodingPageCodec codec = new AuthenticatedEncodingPageCodec(context);
      AuthenticatedSegmentContainer container =
          codec.open(
              seal(
                  codec,
                  analysis,
                  identity,
                  TSEncoding.RLE,
                  TSDataType.INT32,
                  2_000,
                  LeakageMode.STRICT),
              identity);
      QueryIntent intent =
          QueryIntent.builder(3)
              .aligned()
              .addLogicalRange(5, 18)
              .addDeletionRange(10, 12)
              .scanOrder(QueryIntent.ScanOrder.DESCENDING)
              .pagination(1, 7)
              .build();
      AuthenticatedPageQueryExecutor executor =
          new AuthenticatedPageQueryExecutor(context, telemetry);
      AuthenticatedPageQueryExecutor.QueryResult result =
          executor.execute(container, intent, adapter, TSDataType.INT32);

      assertArrayEquals(new long[] {16, 15, 14, 13, 12, 9, 8}, result.getLogicalPositions());
      assertEquals(2, result.getLogicalPositionRanges().getRunCount());
      Column column = result.getColumn();
      assertTrue(column.isNull(0));
      assertEquals(150, column.getInt(1));
      assertEquals(140, column.getInt(2));
      assertEquals(130, column.getInt(3));
      assertTrue(column.isNull(4));
      assertEquals(90, column.getInt(5));
      assertTrue(column.isNull(6));
      assertEquals(
          result.getSelection().getSelectedEntries().size(),
          telemetry.snapshot().getObjectCount(SecureTelemetry.Event.SEGMENT_OPENED));

      long beforeCount = telemetry.snapshot().getObjectCount(SecureTelemetry.Event.SEGMENT_OPENED);
      AuthenticatedPageQueryExecutor.QueryResult count =
          executor.execute(
              container,
              QueryIntent.builder(3)
                  .aligned()
                  .addLogicalRange(5, 18)
                  .addDeletionRange(10, 12)
                  .aggregation(QueryIntent.Aggregation.COUNT)
                  .build(),
              adapter,
              TSDataType.INT32);
      assertEquals(8, count.getCount());
      assertFalse(count.hasColumn());
      assertNotNull(count.getSelection());
      assertEquals(1, count.getSelection().getSelectedEntries().size());
      assertEquals(
          SegmentKind.ALIGNED_BITMAP,
          count.getSelection().getSelectedEntries().get(0).getDescriptor().getSegmentKind());
      assertTrue(count.getAuthenticatedCiphertextBytes() > 0);
      assertTrue(count.getAuthenticatedCiphertextBytes() <= count.getAvailableCiphertextBytes());
      assertEquals(
          beforeCount + 1,
          telemetry.snapshot().getObjectCount(SecureTelemetry.Event.SEGMENT_OPENED));

      AuthenticatedPageQueryExecutor.QueryResult paginatedNonNull =
          executor.execute(
              container,
              QueryIntent.builder(3)
                  .aligned()
                  .build()
                  .withAlignedNonNullPagination(2, 3, QueryIntent.ScanOrder.DESCENDING),
              adapter,
              TSDataType.INT32);
      assertArrayEquals(new long[] {26, 27, 29}, paginatedNonNull.getLogicalPositions());
      assertEquals(24, paginatedNonNull.getPlan().getMatchedRowCountBeforePagination());
      assertEquals(2, paginatedNonNull.getPlan().getPaginationOffsetConsumed());
      assertEquals(3, paginatedNonNull.getPlan().getCandidateRowCount());
      assertEquals(260, paginatedNonNull.getColumn().getInt(0));
      assertEquals(270, paginatedNonNull.getColumn().getInt(1));
      assertEquals(290, paginatedNonNull.getColumn().getInt(2));
    }
  }

  @Test
  public void testAlignedRankReuseAcrossBitmapBlocksAndSparseRanges() throws Exception {
    int rowCount = 520;
    byte[] bitmap = new byte[(rowCount + Byte.SIZE - 1) / Byte.SIZE];
    List<Integer> values = new ArrayList<>();
    for (int row = 0; row < rowCount; row++) {
      if (row != 255 && row != 256 && row != 511) {
        bitmap[row / Byte.SIZE] |= (byte) (0x80 >>> (row % Byte.SIZE));
        values.add(row * 10);
      }
    }
    byte[] encoded =
        alignedPage(
            rowCount, bitmap, encodeRleInt(values.stream().mapToInt(Integer::intValue).toArray()));
    PageIdentity identity = identity(11, 3);
    RleSegmentAdapter adapter = new RleSegmentAdapter(TSDataType.INT32, true, false);
    EncodingAnalysis analysis =
        adapter.analyze(ByteBuffer.wrap(encoded), identity, SegmentPolicy.oneNaturalUnit());

    try (FileCryptoContext context = context(new InMemorySecureTelemetry())) {
      AuthenticatedEncodingPageCodec codec = new AuthenticatedEncodingPageCodec(context);
      AuthenticatedSegmentContainer container =
          codec.open(
              seal(
                  codec,
                  analysis,
                  identity,
                  TSEncoding.RLE,
                  TSDataType.INT32,
                  15_000,
                  LeakageMode.STRICT),
              identity);
      AuthenticatedPageQueryExecutor.QueryResult result =
          new AuthenticatedPageQueryExecutor(context)
              .execute(
                  container,
                  QueryIntent.builder(3)
                      .aligned()
                      .addLogicalRange(250, 263)
                      .addLogicalRange(508, 520)
                      .addDeletionRange(258, 260)
                      .build(),
                  adapter,
                  TSDataType.INT32);

      assertArrayEquals(
          new long[] {
            250, 251, 252, 253, 254, 255, 256, 257, 260, 261, 262, 508, 509, 510, 511, 512, 513,
            514, 515, 516, 517, 518, 519
          },
          result.getLogicalPositions());
      Column column = result.getColumn();
      assertTrue(column.isNull(5));
      assertTrue(column.isNull(6));
      assertTrue(column.isNull(14));
      assertEquals(2500, column.getInt(0));
      assertEquals(5120, column.getInt(15));
      assertEquals(5190, column.getInt(22));
    }
  }

  @Test
  public void testAlignedAllNonNullRangeRetainsEncodedValues() throws Exception {
    int rowCount = 520;
    byte[] bitmap = new byte[(rowCount + Byte.SIZE - 1) / Byte.SIZE];
    Arrays.fill(bitmap, (byte) 0xFF);
    int unusedBits = bitmap.length * Byte.SIZE - rowCount;
    bitmap[bitmap.length - 1] &= (byte) (0xFF << unusedBits);
    int[] values = new int[rowCount];
    Arrays.fill(values, 17);

    PageIdentity identity = identity(12, 3);
    RleSegmentAdapter adapter = new RleSegmentAdapter(TSDataType.INT32, true, false);
    EncodingAnalysis analysis =
        adapter.analyze(
            ByteBuffer.wrap(alignedPage(rowCount, bitmap, encodeRleInt(values))),
            identity,
            SegmentPolicy.oneNaturalUnit());

    try (FileCryptoContext context = context(new InMemorySecureTelemetry())) {
      AuthenticatedEncodingPageCodec codec = new AuthenticatedEncodingPageCodec(context);
      AuthenticatedSegmentContainer container =
          codec.open(
              seal(
                  codec,
                  analysis,
                  identity,
                  TSEncoding.RLE,
                  TSDataType.INT32,
                  16_000,
                  LeakageMode.STRICT),
              identity);
      AuthenticatedPageQueryExecutor.QueryResult result =
          new AuthenticatedPageQueryExecutor(context)
              .execute(
                  container,
                  QueryIntent.builder(3).aligned().addLogicalRange(7, 517).build(),
                  adapter,
                  TSDataType.INT32);

      assertEquals(510, result.getCount());
      assertEquals(1, result.getLogicalPositionRanges().getRunCount());
      assertEquals(7, result.getLogicalPositionRanges().getPosition(0));
      assertEquals(516, result.getLogicalPositionRanges().getPosition(509));
      assertEquals(17, result.getColumn().getInt(0));
      assertEquals(17, result.getColumn().getInt(509));
    }
  }

  @Test
  public void testAlignedRunValidationStillRejectsIndependentOrdinalMismatch() {
    LogicalPositionRanges actual =
        LogicalPositionRanges.fromRanges(
            Arrays.asList(new QueryRequirement.LogicalRange(4, 7)),
            QueryIntent.ScanOrder.ASCENDING);

    try {
      AuthenticatedPageQueryExecutor.validateAlignedValueRun(actual, 0, 3, 3);
      fail("Expected aligned ordinal mismatch rejection");
    } catch (SecureFormatException e) {
      assertEquals(SecureFormatError.MALFORMED_SECURE_FORMAT, e.getError());
    }
  }

  @Test
  public void testValueFilterProjectionPaginationAndAggregateRequirements() throws Exception {
    int[] values = new int[256];
    for (int i = 0; i < values.length; i++) {
      values[i] = i;
    }
    PageIdentity identity = identity(2, 1);
    RleSegmentAdapter adapter = new RleSegmentAdapter(TSDataType.INT32, false, false);
    EncodingAnalysis analysis =
        adapter.analyze(
            ByteBuffer.wrap(encodeRleInt(values)), identity, SegmentPolicy.oneNaturalUnit());
    InMemorySecureTelemetry telemetry = new InMemorySecureTelemetry();
    try (FileCryptoContext context = context(telemetry)) {
      AuthenticatedEncodingPageCodec codec = new AuthenticatedEncodingPageCodec(context);
      AuthenticatedSegmentContainer container =
          codec.open(
              seal(
                  codec,
                  analysis,
                  identity,
                  TSEncoding.RLE,
                  TSDataType.INT32,
                  3_000,
                  LeakageMode.STRICT),
              identity);
      AuthenticatedPageQueryExecutor executor =
          new AuthenticatedPageQueryExecutor(context, telemetry);
      QueryIntent filtered =
          QueryIntent.builder(1)
              .addLogicalRange(20, 220)
              .addDeletionRange(100, 110)
              .valuePredicate(
                  QueryIntent.ValuePredicateCapability.ENCODED_COLUMN,
                  (column, position) -> column.getInt(position) % 17 == 0)
              .pagination(2, 4)
              .build();
      AuthenticatedPageQueryExecutor.QueryResult result =
          executor.execute(container, filtered, adapter, TSDataType.INT32);
      assertArrayEquals(new long[] {68, 85, 119, 136}, result.getLogicalPositions());
      for (int i = 0; i < result.getColumn().getPositionCount(); i++) {
        assertEquals(new int[] {68, 85, 119, 136}[i], result.getColumn().getInt(i));
      }

      long openedBeforeProjection =
          telemetry.snapshot().getObjectCount(SecureTelemetry.Event.SEGMENT_OPENED);
      AuthenticatedPageQueryExecutor.QueryResult projectedOut =
          executor.execute(
              container, QueryIntent.builder(1).projectOnly(4).build(), adapter, TSDataType.INT32);
      assertTrue(projectedOut.isCommitted());
      assertFalse(projectedOut.hasColumn());
      assertEquals(
          openedBeforeProjection,
          telemetry.snapshot().getObjectCount(SecureTelemetry.Event.SEGMENT_OPENED));

      for (QueryIntent.Aggregation aggregation :
          Arrays.asList(
              QueryIntent.Aggregation.SUM,
              QueryIntent.Aggregation.AVG,
              QueryIntent.Aggregation.MIN,
              QueryIntent.Aggregation.MAX)) {
        AuthenticatedPageQueryExecutor.QueryResult aggregateInput =
            executor.execute(
                container,
                QueryIntent.builder(1).addLogicalRange(10, 30).aggregation(aggregation).build(),
                adapter,
                TSDataType.INT32);
        assertEquals(20, aggregateInput.getColumn().getPositionCount());
        assertEquals(10, aggregateInput.getColumn().getInt(0));
        assertEquals(29, aggregateInput.getColumn().getInt(19));
      }
    }
  }

  @Test
  public void testDictionaryFilterPreservesDictionaryAndCountOpensNoSegments() throws Exception {
    List<Binary> values = new ArrayList<>();
    for (int i = 0; i < 200; i++) {
      values.add(binary("entry-" + i % 4));
    }
    PageIdentity identity = identity(3, 2);
    DictionarySegmentAdapter adapter = new DictionarySegmentAdapter(TSDataType.TEXT, false);
    EncodingAnalysis analysis =
        adapter.analyze(
            ByteBuffer.wrap(encodeDictionary(values)), identity, SegmentPolicy.oneNaturalUnit());
    InMemorySecureTelemetry telemetry = new InMemorySecureTelemetry();
    try (FileCryptoContext context = context(telemetry)) {
      AuthenticatedEncodingPageCodec codec = new AuthenticatedEncodingPageCodec(context);
      AuthenticatedSegmentContainer container =
          codec.open(
              seal(
                  codec,
                  analysis,
                  identity,
                  TSEncoding.DICTIONARY,
                  TSDataType.TEXT,
                  4_000,
                  LeakageMode.STRICT),
              identity);
      AuthenticatedPageQueryExecutor executor =
          new AuthenticatedPageQueryExecutor(context, telemetry);

      long beforeCount = telemetry.snapshot().getObjectCount(SecureTelemetry.Event.SEGMENT_OPENED);
      AuthenticatedPageQueryExecutor.QueryResult count =
          executor.execute(
              container,
              QueryIntent.builder(2)
                  .addLogicalRange(25, 125)
                  .aggregation(QueryIntent.Aggregation.COUNT)
                  .build(),
              adapter,
              TSDataType.TEXT);
      assertEquals(100, count.getCount());
      assertEquals(
          beforeCount, telemetry.snapshot().getObjectCount(SecureTelemetry.Event.SEGMENT_OPENED));

      AuthenticatedPageQueryExecutor.QueryResult filtered =
          executor.execute(
              container,
              QueryIntent.builder(2)
                  .addLogicalRange(0, 80)
                  .valuePredicate(
                      QueryIntent.ValuePredicateCapability.ENCODED_COLUMN,
                      (column, position) -> binary("entry-2").equals(column.getBinary(position)))
                  .pagination(3, 5)
                  .build(),
              adapter,
              TSDataType.TEXT);
      assertArrayEquals(new long[] {14, 18, 22, 26, 30}, filtered.getLogicalPositions());
      assertEquals(5, filtered.getLogicalPositionRanges().getRunCount());
      for (int i = 0; i < filtered.getColumn().getPositionCount(); i++) {
        assertEquals(binary("entry-2"), filtered.getColumn().getBinary(i));
      }
      assertTrue(
          filtered.getColumn() instanceof DictionaryColumn
              || containsDictionary(filtered.getColumn()));
    }
  }

  @Test
  public void testFallbackReasonsAndAuthenticatedDirectoryCacheAreObservable() throws Exception {
    int[] values = new int[64];
    Arrays.fill(values, 7);
    PageIdentity identity = identity(4, 0);
    RleSegmentAdapter adapter = new RleSegmentAdapter(TSDataType.INT32, false, false);
    EncodingAnalysis analysis =
        adapter.analyze(
            ByteBuffer.wrap(encodeRleInt(values)), identity, SegmentPolicy.oneNaturalUnit());
    InMemorySecureTelemetry telemetry = new InMemorySecureTelemetry();
    try (FileCryptoContext context = context(telemetry)) {
      AuthenticatedEncodingPageCodec codec = new AuthenticatedEncodingPageCodec(context);
      ByteBuffer sealed =
          seal(
              codec,
              analysis,
              identity,
              TSEncoding.RLE,
              TSDataType.INT32,
              5_000,
              LeakageMode.PERFORMANCE);
      AuthenticatedSegmentContainer first = codec.open(sealed.duplicate(), identity);
      AuthenticatedSegmentContainer second = codec.open(sealed.duplicate(), identity);
      assertEquals(
          1, telemetry.snapshot().getObjectCount(SecureTelemetry.Event.DIRECTORY_CACHE_MISS));
      assertEquals(
          1, telemetry.snapshot().getObjectCount(SecureTelemetry.Event.DIRECTORY_CACHE_HIT));

      AuthenticatedPageQueryExecutor executor =
          new AuthenticatedPageQueryExecutor(context, telemetry);
      AuthenticatedPageQueryExecutor.QueryResult strict =
          executor.execute(
              first, QueryIntent.builder(0).strictLeakageMode().build(), adapter, TSDataType.INT32);
      assertFalse(strict.isCommitted());
      assertEquals(
          QueryPlan.FallbackReason.LEAKAGE_POLICY_MISMATCH, strict.getPlan().getFallbackReason());

      AuthenticatedPageQueryExecutor.QueryResult outer =
          executor.execute(
              second,
              QueryIntent.builder(0)
                  .outerCompressionMode(QueryIntent.OuterCompressionMode.WHOLE_PAGE_AUTHENTICATED)
                  .build(),
              adapter,
              TSDataType.INT32);
      assertFalse(outer.isCommitted());
      assertEquals(
          QueryPlan.FallbackReason.CROSS_SEGMENT_OUTER_COMPRESSION,
          outer.getPlan().getFallbackReason());

      AuthenticatedPageQueryExecutor.QueryResult featureOff =
          executor.execute(
              second,
              QueryIntent.builder(0).featureEnabled(false).build(),
              adapter,
              TSDataType.INT32);
      assertFalse(featureOff.isCommitted());
      assertEquals(
          QueryPlan.FallbackReason.FEATURE_DISABLED, featureOff.getPlan().getFallbackReason());
      assertEquals(3, telemetry.snapshot().getObjectCount(SecureTelemetry.Event.QUERY_FALLBACK));
    }
  }

  @Test
  public void testMaterializationFallbackCommitsAndAdapterFailureAbortsWithoutPartialResult()
      throws Exception {
    int[] values = new int[128];
    Arrays.fill(values, 11);
    PageIdentity identity = identity(5, 0);
    RleSegmentAdapter adapter = new RleSegmentAdapter(TSDataType.INT32, false, false);
    EncodingAnalysis analysis =
        adapter.analyze(
            ByteBuffer.wrap(encodeRleInt(values)), identity, SegmentPolicy.oneNaturalUnit());
    InMemorySecureTelemetry telemetry = new InMemorySecureTelemetry();
    try (FileCryptoContext context = context(telemetry)) {
      AuthenticatedEncodingPageCodec codec = new AuthenticatedEncodingPageCodec(context);
      AuthenticatedSegmentContainer container =
          codec.open(
              seal(
                  codec,
                  analysis,
                  identity,
                  TSEncoding.RLE,
                  TSDataType.INT32,
                  6_000,
                  LeakageMode.STRICT),
              identity);
      AuthenticatedPageQueryExecutor executor =
          new AuthenticatedPageQueryExecutor(context, telemetry);
      AuthenticatedPageQueryExecutor.QueryResult materialized =
          executor.execute(
              container,
              QueryIntent.builder(0)
                  .valuePredicate(
                      QueryIntent.ValuePredicateCapability.MATERIALIZATION_REQUIRED,
                      (column, position) -> column.getInt(position) == 11)
                  .pagination(0, 3)
                  .build(),
              adapter,
              TSDataType.INT32);
      assertTrue(materialized.isCommitted());
      assertEquals(
          QueryPlan.FallbackReason.OPERATOR_REQUIRES_MATERIALIZATION,
          materialized.getPlan().getFallbackReason());
      assertArrayEquals(new int[] {11, 11, 11}, materialized.getColumn().getInts());

      EncodingSegmentAdapter failing =
          new EncodingSegmentAdapter() {
            @Override
            public EncodingAnalysis analyze(
                ByteBuffer originalEncodedPage, PageIdentity pageIdentity, SegmentPolicy policy) {
              return adapter.analyze(originalEncodedPage, pageIdentity, policy);
            }

            @Override
            public Column toColumn(
                VerifiedCompressedSegment segment, VerifiedDependencySet dependencies)
                throws IOException {
              throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
            }
          };
      long committedBefore =
          telemetry.snapshot().getObjectCount(SecureTelemetry.Event.QUERY_COMMITTED);
      try {
        executor.execute(container, QueryIntent.builder(0).build(), failing, TSDataType.INT32);
        fail("Expected query abort");
      } catch (SecureFormatException e) {
        assertEquals(SecureFormatError.MALFORMED_SECURE_FORMAT, e.getError());
      }
      assertEquals(
          committedBefore,
          telemetry.snapshot().getObjectCount(SecureTelemetry.Event.QUERY_COMMITTED));
      assertEquals(1, telemetry.snapshot().getObjectCount(SecureTelemetry.Event.QUERY_ABORTED));
    }
  }

  @Test
  public void testPairedTimeValueQueryAutomaticallyTransfersExactPositions() throws Exception {
    long[] timestamps = new long[260];
    int[] values = new int[260];
    for (int i = 0; i < timestamps.length; i++) {
      timestamps[i] = 1_000 + i;
      values[i] = i % 10;
    }
    PageIdentity timeIdentity = identity(6, 0);
    PageIdentity valueIdentity = identity(6, 1);
    Ts2DiffSegmentAdapter timeAdapter =
        new Ts2DiffSegmentAdapter(TSDataType.TIMESTAMP, false, true);
    RleSegmentAdapter valueAdapter = new RleSegmentAdapter(TSDataType.INT32, false, false);
    EncodingAnalysis timeAnalysis =
        timeAdapter.analyze(
            ByteBuffer.wrap(encodeDeltaLong(timestamps)),
            timeIdentity,
            SegmentPolicy.oneNaturalUnit());
    EncodingAnalysis valueAnalysis =
        valueAdapter.analyze(
            ByteBuffer.wrap(encodeRleInt(values)), valueIdentity, SegmentPolicy.oneNaturalUnit());

    InMemorySecureTelemetry telemetry = new InMemorySecureTelemetry();
    try (FileCryptoContext context = context(telemetry)) {
      AuthenticatedEncodingPageCodec codec = new AuthenticatedEncodingPageCodec(context);
      AuthenticatedSegmentContainer timeContainer =
          codec.open(
              seal(
                  codec,
                  timeAnalysis,
                  timeIdentity,
                  TSEncoding.TS_2DIFF,
                  TSDataType.TIMESTAMP,
                  7_000,
                  LeakageMode.STRICT),
              timeIdentity);
      AuthenticatedSegmentContainer valueContainer =
          codec.open(
              seal(
                  codec,
                  valueAnalysis,
                  valueIdentity,
                  TSEncoding.RLE,
                  TSDataType.INT32,
                  9_000,
                  LeakageMode.STRICT),
              valueIdentity);
      AuthenticatedPageQueryExecutor executor =
          new AuthenticatedPageQueryExecutor(context, telemetry);
      AuthenticatedPageQueryExecutor.PairedQueryResult result =
          executor.executePaired(
              timeContainer,
              QueryIntent.builder(0).timeColumn().addTimeRange(1_050, 1_069).build(),
              timeAdapter,
              valueContainer,
              QueryIntent.builder(1)
                  .valuePredicate(
                      QueryIntent.ValuePredicateCapability.ENCODED_COLUMN,
                      (column, position) -> column.getInt(position) >= 5)
                  .scanOrder(QueryIntent.ScanOrder.DESCENDING)
                  .pagination(1, 4)
                  .build(),
              valueAdapter,
              TSDataType.INT32,
              0,
              0);

      assertTrue(result.isCommitted());
      assertArrayEquals(new long[] {68, 67, 66, 65}, result.getLogicalPositions());
      for (int i = 0; i < 4; i++) {
        assertEquals(new long[] {1_068, 1_067, 1_066, 1_065}[i], result.getTimeColumn().getLong(i));
        assertEquals(new int[] {8, 7, 6, 5}[i], result.getValueColumn().getInt(i));
      }
      assertEquals(
          1, telemetry.snapshot().getObjectCount(SecureTelemetry.Event.PAIRED_QUERY_COMMITTED));

      long openedBeforeEmpty =
          telemetry.snapshot().getObjectCount(SecureTelemetry.Event.SEGMENT_OPENED);
      AuthenticatedPageQueryExecutor.PairedQueryResult empty =
          executor.executePaired(
              timeContainer,
              QueryIntent.builder(0).timeColumn().addTimeRange(9_000, 9_100).build(),
              timeAdapter,
              valueContainer,
              QueryIntent.builder(1).build(),
              valueAdapter,
              TSDataType.INT32,
              0,
              0);
      assertTrue(empty.isCommitted());
      assertEquals(0, empty.getCount());
      assertEquals(
          openedBeforeEmpty,
          telemetry.snapshot().getObjectCount(SecureTelemetry.Event.SEGMENT_OPENED));
    }
  }

  @Test
  public void testAlignedBitmapRejectsAuthenticatedNonCanonicalPadding() {
    ByteBuffer malformed =
        ByteBuffer.allocate(Integer.BYTES + 2)
            .order(ByteOrder.BIG_ENDIAN)
            .putInt(9)
            .put((byte) 0x80)
            .put((byte) 0x01);
    malformed.flip();
    try {
      AlignedBitmapIndex.parse(malformed);
      fail("Expected non-zero bitmap padding rejection");
    } catch (SecureFormatException e) {
      assertEquals(SecureFormatError.MALFORMED_SECURE_FORMAT, e.getError());
    }
  }

  private static int dataSegmentCount(EncodingAnalysis analysis) {
    int count = 0;
    for (PlaintextSegmentSpec segment : analysis.getSegments()) {
      switch (segment.getKind()) {
        case RLE_RUNS:
        case DICT_IDS:
        case TS2DIFF_PACKS:
        case WHOLE_PAGE:
          count++;
          break;
        default:
          break;
      }
    }
    return count;
  }

  private static int directoryLength(ByteBuffer sealed) {
    ByteBuffer header = sealed.duplicate();
    header.limit(header.position() + AuthenticatedSegmentContainerCodec.HEADER_SIZE);
    return AuthenticatedSegmentContainerCodec.authenticatedDirectoryRecordLength(header.slice());
  }

  private static AuthenticatedSegmentContainer sparseContainer(
      AuthenticatedEncodingPageCodec codec,
      ByteBuffer sealed,
      PageIdentity identity,
      int directoryLength) {
    ByteBuffer directory = sealed.duplicate();
    directory.limit(directory.position() + directoryLength);
    return codec.openDirectory(directory.slice(), identity, sealed.remaining());
  }

  private static void install(
      AuthenticatedEncodingPageCodec codec,
      ByteBuffer sealed,
      int directoryLength,
      AuthenticatedSegmentContainer container,
      SegmentSelection selection) {
    List<EncryptedSegment> frames = new ArrayList<>();
    for (org.apache.tsfile.encrypt.segment.SegmentDirectory.Entry entry :
        selection.getSelectedEntries()) {
      org.apache.tsfile.encrypt.segment.SegmentDescriptor descriptor = entry.getDescriptor();
      int start = Math.addExact(directoryLength, Math.toIntExact(descriptor.getCiphertextOffset()));
      ByteBuffer frame = sealed.duplicate();
      frame.position(start).limit(Math.addExact(start, descriptor.getCiphertextLength()));
      frames.add(new EncryptedSegment(descriptor, frame.slice()));
    }
    codec.installSelectedFrames(container, frames);
  }

  private static boolean containsDictionary(Column column) {
    if (!(column instanceof org.apache.tsfile.read.common.block.column.SegmentedColumn)) {
      return false;
    }
    org.apache.tsfile.read.common.block.column.SegmentedColumn segmented =
        (org.apache.tsfile.read.common.block.column.SegmentedColumn) column;
    for (int i = 0; i < segmented.getSegmentCount(); i++) {
      if (segmented.getSegment(i) instanceof DictionaryColumn) {
        return true;
      }
    }
    return false;
  }

  private static ByteBuffer seal(
      AuthenticatedEncodingPageCodec codec,
      EncodingAnalysis analysis,
      PageIdentity identity,
      TSEncoding encoding,
      TSDataType dataType,
      long firstNonce,
      LeakageMode leakageMode) {
    return codec
        .seal(
            analysis,
            identity,
            new NonceAllocator(KEY_EPOCH, NONCE_DOMAIN, firstNonce, firstNonce + 1_000),
            Byte.toUnsignedInt(encoding.serialize()),
            Byte.toUnsignedInt(dataType.getType()),
            0,
            0,
            leakageMode)
        .getContainer();
  }

  private static byte[] encodeDeltaLong(long[] values) throws Exception {
    DeltaBinaryEncoder.LongDeltaEncoder encoder = new DeltaBinaryEncoder.LongDeltaEncoder();
    ByteArrayOutputStream output = new ByteArrayOutputStream();
    for (long value : values) {
      encoder.encode(value, output);
    }
    encoder.flush(output);
    return output.toByteArray();
  }

  private static byte[] encodeRleInt(int[] values) throws Exception {
    IntRleEncoder encoder = new IntRleEncoder();
    ByteArrayOutputStream output = new ByteArrayOutputStream();
    for (int value : values) {
      encoder.encode(value, output);
    }
    encoder.flush(output);
    return output.toByteArray();
  }

  private static byte[] encodeRleLong(long[] values) throws Exception {
    LongRleEncoder encoder = new LongRleEncoder();
    ByteArrayOutputStream output = new ByteArrayOutputStream();
    for (long value : values) {
      encoder.encode(value, output);
    }
    encoder.flush(output);
    return output.toByteArray();
  }

  private static byte[] encodeDictionary(List<Binary> values) {
    DictionaryEncoder encoder = new DictionaryEncoder();
    ByteArrayOutputStream output = new ByteArrayOutputStream();
    for (Binary value : values) {
      encoder.encode(value, output);
    }
    encoder.flush(output);
    return output.toByteArray();
  }

  private static byte[] alignedPage(int rowCount, byte[] bitmap, byte[] encodedValues) {
    return ByteBuffer.allocate(Integer.BYTES + bitmap.length + encodedValues.length)
        .order(ByteOrder.BIG_ENDIAN)
        .putInt(rowCount)
        .put(bitmap)
        .put(encodedValues)
        .array();
  }

  private static Binary binary(String value) {
    return new Binary(value, TSFileConfig.STRING_CHARSET);
  }

  private static PageIdentity identity(int pageOrdinal, int columnOrdinal) {
    return new PageIdentity(FILE_ID, FILE_EPOCH, 1, 0, 0, pageOrdinal, columnOrdinal, MEASUREMENT);
  }

  private static FileCryptoContext context(InMemorySecureTelemetry telemetry) {
    FileCryptoContext context =
        telemetry == null
            ? new FileCryptoContext(FILE_ID, FILE_EPOCH, ROOT_DEK)
            : new FileCryptoContext(FILE_ID, FILE_EPOCH, ROOT_DEK, telemetry);
    context.registerEpoch(KEY_EPOCH, NONCE_DOMAIN);
    return context;
  }

  private static byte[] repeated(int length, byte value) {
    byte[] result = new byte[length];
    Arrays.fill(result, value);
    return result;
  }

  private static byte[] hex(String value) {
    byte[] result = new byte[value.length() / 2];
    for (int i = 0; i < result.length; i++) {
      result[i] = (byte) Integer.parseInt(value.substring(i * 2, i * 2 + 2), 16);
    }
    return result;
  }
}
