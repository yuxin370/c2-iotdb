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
import org.apache.tsfile.encoding.decoder.FloatDecoder;
import org.apache.tsfile.encoding.encoder.DeltaBinaryEncoder;
import org.apache.tsfile.encoding.encoder.FloatEncoder;
import org.apache.tsfile.encrypt.segment.AuthenticatedSegmentCodec;
import org.apache.tsfile.encrypt.segment.AuthenticatedSegmentContainer;
import org.apache.tsfile.encrypt.segment.AuthenticatedSegmentSelector;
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
import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.file.metadata.enums.TSEncoding;
import org.apache.tsfile.read.common.block.column.DeltaEncodedColumn;

import org.junit.Test;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

public class Ts2DiffSegmentAdapterTest {

  private static final byte[] FILE_ID = hex("00112233445566778899aabbccddeeff");
  private static final byte[] ROOT_DEK =
      hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
  private static final byte[] MEASUREMENT = repeated(32, (byte) 0x5A);
  private static final long FILE_EPOCH = 91;
  private static final int KEY_EPOCH = 1;
  private static final int NONCE_DOMAIN = 0x4d330001;

  @Test
  public void testLogicalTargetsRespectIndivisiblePacksAndRoundTrip() throws Exception {
    long[] values = new long[300];
    for (int i = 0; i < values.length; i++) {
      values[i] = 1_000L + i * 10L;
    }
    byte[] encoded = encodeLong(values);
    PageIdentity identity = identity(0, 0);
    Ts2DiffSegmentAdapter adapter = new Ts2DiffSegmentAdapter(TSDataType.INT64, false, false);
    int[] targets = {128, 256, 258};
    int[][] counts = {{129, 129, 42}, {129, 171}, {258, 42}};
    for (int test = 0; test < targets.length; test++) {
      EncodingAnalysis analysis =
          adapter.analyze(
              ByteBuffer.wrap(encoded),
              identity,
              new SegmentPolicy(
                  Integer.MAX_VALUE,
                  0,
                  targets[test],
                  SegmentPolicy.DEFAULT_MAX_PAGE_BYTES,
                  SegmentPolicy.DEFAULT_MAX_LOGICAL_POSITIONS));
      assertArrayEquals(encoded, concatenate(analysis));
      assertEquals(counts[test].length, analysis.getSegments().size());
      for (int i = 0; i < counts[test].length; i++) {
        assertEquals(counts[test][i], analysis.getSegments().get(i).getLogicalCount());
      }
      try (FileCryptoContext context = context(null)) {
        AuthenticatedEncodingPageCodec codec = new AuthenticatedEncodingPageCodec(context);
        AuthenticatedSegmentContainer opened =
            codec.open(
                seal(codec, analysis, identity, TSDataType.INT64, 1000).getContainer(), identity);
        Column full =
            codec.openColumns(
                opened,
                new AuthenticatedSegmentSelector().selectAll(opened.getDirectory()),
                adapter,
                TSDataType.INT64);
        assertEquals(values.length, full.getPositionCount());
        for (int i = 0; i < values.length; i++) {
          assertEquals(values[i], full.getLong(i));
        }
      }
    }
  }

  @Test
  public void testByteTargetGroupsWholePacksWithoutChangingBytes() throws Exception {
    long[] values = new long[2048];
    java.util.Random random = new java.util.Random(17);
    for (int i = 0; i < values.length; i++) {
      values[i] = random.nextInt(1_000_000);
    }
    byte[] encoded = encodeLong(values);
    assertTrue(encoded.length > 4096);
    EncodingAnalysis analysis =
        new Ts2DiffSegmentAdapter(TSDataType.INT64, false, false)
            .analyze(
                ByteBuffer.wrap(encoded),
                identity(0, 0),
                new SegmentPolicy(
                    Integer.MAX_VALUE,
                    4096,
                    SegmentPolicy.DEFAULT_MAX_LOGICAL_POSITIONS,
                    SegmentPolicy.DEFAULT_MAX_PAGE_BYTES,
                    SegmentPolicy.DEFAULT_MAX_LOGICAL_POSITIONS));
    assertTrue(analysis.getSegments().size() > 1);
    for (PlaintextSegmentSpec segment : analysis.getSegments()) {
      assertTrue(segment.getPlaintext().remaining() <= 4096);
    }
    assertArrayEquals(encoded, concatenate(analysis));
  }

  @Test
  public void testTimePredicateSelectsOnePackAndPreservesDeltaSumAndAvg() throws Exception {
    long[] values = new long[300];
    for (int i = 0; i < values.length; i++) {
      values[i] = 1_000L + i * 10L;
    }
    byte[] encoded = encodeLong(values);
    PageIdentity identity = identity(0, 0);
    Ts2DiffSegmentAdapter adapter = new Ts2DiffSegmentAdapter(TSDataType.TIMESTAMP, false, true);
    EncodingAnalysis analysis =
        adapter.analyze(ByteBuffer.wrap(encoded), identity, SegmentPolicy.oneNaturalUnit());

    assertEquals(3, analysis.getSegments().size());
    assertEquals(129, analysis.getSegments().get(0).getLogicalCount());
    assertEquals(129, analysis.getSegments().get(1).getLogicalCount());
    assertEquals(42, analysis.getSegments().get(2).getLogicalCount());
    assertArrayEquals(encoded, concatenate(analysis));

    InMemorySecureTelemetry telemetry = new InMemorySecureTelemetry();
    try (FileCryptoContext context = context(telemetry)) {
      AuthenticatedEncodingPageCodec pageCodec = new AuthenticatedEncodingPageCodec(context);
      AuthenticatedEncodingPageCodec.SealedPage sealed =
          seal(pageCodec, analysis, identity, TSDataType.TIMESTAMP, 1);
      AuthenticatedSegmentContainer opened = pageCodec.open(sealed.getContainer(), identity);
      SegmentSelection selection =
          new AuthenticatedSegmentSelector()
              .select(
                  opened.getDirectory(),
                  QueryRequirement.builder().addTimeRange(2_400, 2_500).build());

      assertEquals(1, selection.getSelectedEntries().size());
      assertEquals(1, selection.getSelectedEntries().get(0).getDescriptor().getSegmentOrdinal());
      assertEquals(1, selection.getPhysicalRanges().size());
      Column column = pageCodec.openColumns(opened, selection, adapter, TSDataType.TIMESTAMP);
      assertTrue(column instanceof DeltaEncodedColumn);
      assertEquals(129, column.getPositionCount());
      assertEquals(values[129], column.getLong(0));
      assertEquals(values[257], column.getLong(128));

      DeltaEncodedColumn.SumSummary summary =
          ((DeltaEncodedColumn) column).getSumSummary().orElseThrow(AssertionError::new);
      double expectedSum = 0;
      for (int i = 129; i <= 257; i++) {
        expectedSum += values[i];
      }
      assertEquals(expectedSum, summary.getSum(), 0);
      assertEquals(expectedSum / 129, summary.getSum() / summary.getCount(), 0);
      assertEquals(1, telemetry.snapshot().getObjectCount(SecureTelemetry.Event.SEGMENT_OPENED));
    }
  }

  @Test
  public void testAlignedFloatSelectionIncludesTransitiveBitmapAndPrefix() throws Exception {
    int rowCount = 300;
    byte[] bitmap = new byte[(rowCount + Byte.SIZE - 1) / Byte.SIZE];
    List<Float> values = new ArrayList<>();
    for (int row = 0; row < rowCount; row++) {
      if (row % 3 != 0) {
        bitmap[row / Byte.SIZE] |= (byte) (0x80 >>> (row % Byte.SIZE));
        values.add(row / 100.0F);
      }
    }
    byte[] encodedValues = encodeFloat(values, 2);
    byte[] page = alignedPage(rowCount, bitmap, encodedValues);
    PageIdentity identity = identity(1, 1);
    Ts2DiffSegmentAdapter adapter = new Ts2DiffSegmentAdapter(TSDataType.FLOAT, true, false);
    EncodingAnalysis analysis =
        adapter.analyze(ByteBuffer.wrap(page), identity, SegmentPolicy.oneNaturalUnit());

    assertEquals(SegmentKind.ALIGNED_BITMAP, analysis.getSegments().get(0).getKind());
    assertEquals(SegmentKind.ENCODING_PREFIX, analysis.getSegments().get(1).getKind());
    assertEquals(2, analysis.getDependencies().size());
    assertArrayEquals(page, concatenate(analysis));

    try (FileCryptoContext context = context(null)) {
      AuthenticatedEncodingPageCodec pageCodec = new AuthenticatedEncodingPageCodec(context);
      AuthenticatedEncodingPageCodec.SealedPage sealed =
          seal(pageCodec, analysis, identity, TSDataType.FLOAT, 1_000);
      AuthenticatedSegmentContainer opened = pageCodec.open(sealed.getContainer(), identity);
      AuthenticatedSegmentSelector selector = new AuthenticatedSegmentSelector();

      SegmentSelection bitmapSelection =
          selector.select(
              opened.getDirectory(),
              QueryRequirement.builder()
                  .metadataOnly()
                  .requireDependency(SegmentKind.ALIGNED_BITMAP)
                  .build());
      assertEquals(1, bitmapSelection.getSelectedEntries().size());
      ByteBuffer verifiedBitmap =
          pageCodec.openDependency(opened, bitmapSelection, SegmentKind.ALIGNED_BITMAP);
      Ts2DiffSegmentAdapter.ValueRange valueRange =
          Ts2DiffSegmentAdapter.alignedRowsToValues(verifiedBitmap, 210, 230);
      assertEquals(140, valueRange.getStart());
      assertEquals(13, valueRange.getCount());

      SegmentSelection valueSelection =
          selector.select(
              opened.getDirectory(),
              QueryRequirement.builder()
                  .addLogicalRange(
                      valueRange.getStart(), valueRange.getStart() + valueRange.getCount())
                  .build());
      assertEquals(3, valueSelection.getSelectedEntries().size());
      assertTrue(valueSelection.includesOrdinal(0));
      assertTrue(valueSelection.includesOrdinal(1));
      assertFalse(valueSelection.includesOrdinal(2));
      assertTrue(valueSelection.includesOrdinal(3));

      Column column = pageCodec.openColumns(opened, valueSelection, adapter, TSDataType.FLOAT);
      assertTrue(column instanceof DeltaEncodedColumn);
      assertEquals(71, column.getPositionCount());
      assertEquals(values.get(129), column.getFloat(0), 0);
      assertEquals(values.get(199), column.getFloat(70), 0);
    }
  }

  @Test
  public void testFloatRawFallbackMatchesExistingDecoderAcrossPacks() throws Exception {
    List<Float> values = new ArrayList<>();
    for (int i = 0; i < 260; i++) {
      values.add(i / 10.0F);
    }
    values.set(20, Float.NaN);
    values.set(150, Float.MAX_VALUE);
    byte[] encoded = encodeFloat(values, 2);
    PageIdentity identity = identity(2, 0);
    Ts2DiffSegmentAdapter adapter = new Ts2DiffSegmentAdapter(TSDataType.FLOAT, false, false);
    EncodingAnalysis analysis =
        adapter.analyze(ByteBuffer.wrap(encoded), identity, SegmentPolicy.oneNaturalUnit());

    try (FileCryptoContext context = context(null)) {
      AuthenticatedEncodingPageCodec pageCodec = new AuthenticatedEncodingPageCodec(context);
      AuthenticatedEncodingPageCodec.SealedPage sealed =
          seal(pageCodec, analysis, identity, TSDataType.FLOAT, 2_000);
      AuthenticatedSegmentContainer opened = pageCodec.open(sealed.getContainer(), identity);
      SegmentSelection selection =
          new AuthenticatedSegmentSelector()
              .select(opened.getDirectory(), QueryRequirement.builder().build());
      Column actual = pageCodec.openColumns(opened, selection, adapter, TSDataType.FLOAT);

      FloatDecoder reference = new FloatDecoder(TSEncoding.TS_2DIFF, TSDataType.FLOAT);
      ByteBuffer input = ByteBuffer.wrap(encoded);
      for (int i = 0; i < values.size(); i++) {
        assertEquals(
            Float.floatToIntBits(reference.readFloat(input)),
            Float.floatToIntBits(actual.getFloat(i)));
      }
      assertFalse(input.hasRemaining());
    }
  }

  @Test
  public void testIntDateInt64AndDoubleUseTheSameAdapterContract() throws Exception {
    int[] intValues = new int[140];
    long[] longValues = new long[140];
    List<Double> doubleValues = new ArrayList<>();
    for (int i = 0; i < 140; i++) {
      intValues[i] = 10_000 - i * 3;
      longValues[i] = 10_000_000_000L + i * 17L;
      doubleValues.add(i * 1.25D);
    }

    assertIntRoundTrip(TSDataType.INT32, intValues, identity(4, 0), 4_000);
    assertIntRoundTrip(TSDataType.DATE, intValues, identity(5, 0), 5_000);
    assertLongRoundTrip(longValues, identity(6, 0), 6_000);

    byte[] encodedDouble = encodeDouble(doubleValues, 2);
    PageIdentity doubleIdentity = identity(7, 0);
    Ts2DiffSegmentAdapter doubleAdapter =
        new Ts2DiffSegmentAdapter(TSDataType.DOUBLE, false, false);
    EncodingAnalysis doubleAnalysis =
        doubleAdapter.analyze(
            ByteBuffer.wrap(encodedDouble), doubleIdentity, SegmentPolicy.oneNaturalUnit());
    try (FileCryptoContext context = context(null)) {
      AuthenticatedEncodingPageCodec codec = new AuthenticatedEncodingPageCodec(context);
      AuthenticatedSegmentContainer opened =
          codec.open(
              seal(codec, doubleAnalysis, doubleIdentity, TSDataType.DOUBLE, 7_000).getContainer(),
              doubleIdentity);
      Column actual =
          codec.openColumns(
              opened,
              new AuthenticatedSegmentSelector()
                  .select(opened.getDirectory(), QueryRequirement.builder().build()),
              doubleAdapter,
              TSDataType.DOUBLE);
      for (int i = 0; i < doubleValues.size(); i++) {
        assertEquals(doubleValues.get(i), actual.getDouble(i), 0);
      }
    }
  }

  @Test
  public void testRestartMetadataIsAuthenticatedAndMalformedPacksFailBoundedly() throws Exception {
    long[] values = new long[140];
    for (int i = 0; i < values.length; i++) {
      values[i] = i * 7L;
    }
    byte[] encoded = encodeLong(values);
    PageIdentity identity = identity(3, 0);
    Ts2DiffSegmentAdapter adapter = new Ts2DiffSegmentAdapter(TSDataType.INT64, false, false);
    EncodingAnalysis analysis =
        adapter.analyze(ByteBuffer.wrap(encoded), identity, SegmentPolicy.oneNaturalUnit());

    try (FileCryptoContext context = context(null)) {
      AuthenticatedEncodingPageCodec pageCodec = new AuthenticatedEncodingPageCodec(context);
      AuthenticatedEncodingPageCodec.SealedPage sealed =
          seal(pageCodec, analysis, identity, TSDataType.INT64, 3_000);
      AuthenticatedSegmentContainer opened = pageCodec.open(sealed.getContainer(), identity);
      EncryptedSegment original = opened.getSegments().get(0);
      SegmentDescriptor descriptor = original.getDescriptor();
      SegmentDescriptor tamperedDescriptor =
          descriptor.toBuilder()
              .codecParameters(descriptor.getCodecParameter0() + 1, descriptor.getCodecParameter1())
              .build();
      EncryptedSegment tampered =
          new EncryptedSegment(tamperedDescriptor, original.getCiphertext());
      expectError(
          SecureFormatError.AUTHENTICATION_FAILED,
          () -> new AuthenticatedSegmentCodec(context).open(tampered));

      expectError(
          SecureFormatError.IDENTITY_MISMATCH,
          () ->
              pageCodec.seal(
                  analysis,
                  identity,
                  new NonceAllocator(KEY_EPOCH, NONCE_DOMAIN + 1, 9_000, 9_100),
                  Byte.toUnsignedInt(TSEncoding.TS_2DIFF.serialize()),
                  Byte.toUnsignedInt(TSDataType.INT64.getType()),
                  0,
                  0,
                  LeakageMode.STRICT));
    }

    ByteBuffer invalidWidth = ByteBuffer.allocate(24).order(ByteOrder.BIG_ENDIAN);
    invalidWidth.putInt(1).putInt(65).putLong(0).putLong(0).flip();
    expectError(
        SecureFormatError.MALFORMED_SECURE_FORMAT,
        () -> adapter.analyze(invalidWidth, identity, SegmentPolicy.oneNaturalUnit()));

    byte[] truncated = Arrays.copyOf(encoded, encoded.length - 1);
    expectError(
        SecureFormatError.MALFORMED_SECURE_FORMAT,
        () ->
            adapter.analyze(ByteBuffer.wrap(truncated), identity, SegmentPolicy.oneNaturalUnit()));

    ByteBuffer nonCanonicalFloatPrefix = ByteBuffer.allocate(2 + 16).order(ByteOrder.BIG_ENDIAN);
    nonCanonicalFloatPrefix.put((byte) 0x80).put((byte) 0);
    nonCanonicalFloatPrefix.putInt(0).putInt(0).putInt(Integer.MAX_VALUE).putInt(1).flip();
    Ts2DiffSegmentAdapter floatAdapter = new Ts2DiffSegmentAdapter(TSDataType.FLOAT, false, false);
    expectError(
        SecureFormatError.MALFORMED_SECURE_FORMAT,
        () ->
            floatAdapter.analyze(
                nonCanonicalFloatPrefix, identity, SegmentPolicy.oneNaturalUnit()));
  }

  private static AuthenticatedEncodingPageCodec.SealedPage seal(
      AuthenticatedEncodingPageCodec codec,
      EncodingAnalysis analysis,
      PageIdentity identity,
      TSDataType dataType,
      long firstNonce) {
    return codec.seal(
        analysis,
        identity,
        new NonceAllocator(KEY_EPOCH, NONCE_DOMAIN, firstNonce, firstNonce + 100),
        Byte.toUnsignedInt(TSEncoding.TS_2DIFF.serialize()),
        Byte.toUnsignedInt(dataType.getType()),
        0,
        0,
        LeakageMode.STRICT);
  }

  private static byte[] encodeLong(long[] values) throws Exception {
    DeltaBinaryEncoder.LongDeltaEncoder encoder = new DeltaBinaryEncoder.LongDeltaEncoder();
    ByteArrayOutputStream output = new ByteArrayOutputStream();
    for (long value : values) {
      encoder.encode(value, output);
    }
    encoder.flush(output);
    return output.toByteArray();
  }

  private static byte[] encodeInt(int[] values) throws Exception {
    DeltaBinaryEncoder.IntDeltaEncoder encoder = new DeltaBinaryEncoder.IntDeltaEncoder();
    ByteArrayOutputStream output = new ByteArrayOutputStream();
    for (int value : values) {
      encoder.encode(value, output);
    }
    encoder.flush(output);
    return output.toByteArray();
  }

  private static byte[] encodeFloat(List<Float> values, int maxPointNumber) throws Exception {
    FloatEncoder encoder = new FloatEncoder(TSEncoding.TS_2DIFF, TSDataType.FLOAT, maxPointNumber);
    ByteArrayOutputStream output = new ByteArrayOutputStream();
    for (float value : values) {
      encoder.encode(value, output);
    }
    encoder.flush(output);
    return output.toByteArray();
  }

  private static byte[] encodeDouble(List<Double> values, int maxPointNumber) throws Exception {
    FloatEncoder encoder = new FloatEncoder(TSEncoding.TS_2DIFF, TSDataType.DOUBLE, maxPointNumber);
    ByteArrayOutputStream output = new ByteArrayOutputStream();
    for (double value : values) {
      encoder.encode(value, output);
    }
    encoder.flush(output);
    return output.toByteArray();
  }

  private static void assertIntRoundTrip(
      TSDataType type, int[] values, PageIdentity identity, long firstNonce) throws Exception {
    byte[] encoded = encodeInt(values);
    Ts2DiffSegmentAdapter adapter = new Ts2DiffSegmentAdapter(type, false, false);
    EncodingAnalysis analysis =
        adapter.analyze(ByteBuffer.wrap(encoded), identity, SegmentPolicy.oneNaturalUnit());
    try (FileCryptoContext context = context(null)) {
      AuthenticatedEncodingPageCodec codec = new AuthenticatedEncodingPageCodec(context);
      AuthenticatedSegmentContainer opened =
          codec.open(seal(codec, analysis, identity, type, firstNonce).getContainer(), identity);
      Column actual =
          codec.openColumns(
              opened,
              new AuthenticatedSegmentSelector()
                  .select(opened.getDirectory(), QueryRequirement.builder().build()),
              adapter,
              type);
      for (int i = 0; i < values.length; i++) {
        assertEquals(values[i], actual.getInt(i));
      }
    }
  }

  private static void assertLongRoundTrip(long[] values, PageIdentity identity, long firstNonce)
      throws Exception {
    byte[] encoded = encodeLong(values);
    Ts2DiffSegmentAdapter adapter = new Ts2DiffSegmentAdapter(TSDataType.INT64, false, false);
    EncodingAnalysis analysis =
        adapter.analyze(ByteBuffer.wrap(encoded), identity, SegmentPolicy.oneNaturalUnit());
    try (FileCryptoContext context = context(null)) {
      AuthenticatedEncodingPageCodec codec = new AuthenticatedEncodingPageCodec(context);
      AuthenticatedSegmentContainer opened =
          codec.open(
              seal(codec, analysis, identity, TSDataType.INT64, firstNonce).getContainer(),
              identity);
      Column actual =
          codec.openColumns(
              opened,
              new AuthenticatedSegmentSelector()
                  .select(opened.getDirectory(), QueryRequirement.builder().build()),
              adapter,
              TSDataType.INT64);
      for (int i = 0; i < values.length; i++) {
        assertEquals(values[i], actual.getLong(i));
      }
    }
  }

  private static byte[] alignedPage(int rowCount, byte[] bitmap, byte[] encodedValues) {
    return ByteBuffer.allocate(Integer.BYTES + bitmap.length + encodedValues.length)
        .order(ByteOrder.BIG_ENDIAN)
        .putInt(rowCount)
        .put(bitmap)
        .put(encodedValues)
        .array();
  }

  private static byte[] concatenate(EncodingAnalysis analysis) {
    int length = 0;
    for (PlaintextSegmentSpec segment : analysis.getSegments()) {
      length += segment.getPlaintext().remaining();
    }
    ByteBuffer output = ByteBuffer.allocate(length);
    for (PlaintextSegmentSpec segment : analysis.getSegments()) {
      output.put(segment.getPlaintext());
    }
    return output.array();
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

  private static void expectError(SecureFormatError expected, ThrowingRunnable runnable)
      throws Exception {
    try {
      runnable.run();
      fail("Expected " + expected);
    } catch (SecureFormatException e) {
      assertEquals(expected, e.getError());
    }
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

  @FunctionalInterface
  private interface ThrowingRunnable {
    void run() throws Exception;
  }
}
