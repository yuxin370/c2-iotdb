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
import org.apache.tsfile.encoding.decoder.FloatDecoder;
import org.apache.tsfile.encoding.encoder.FloatEncoder;
import org.apache.tsfile.encoding.encoder.IntRleEncoder;
import org.apache.tsfile.encoding.encoder.LongRleEncoder;
import org.apache.tsfile.encrypt.segment.AuthenticatedSegmentCodec;
import org.apache.tsfile.encrypt.segment.AuthenticatedSegmentContainer;
import org.apache.tsfile.encrypt.segment.AuthenticatedSegmentSelector;
import org.apache.tsfile.encrypt.segment.EncryptedSegment;
import org.apache.tsfile.encrypt.segment.FileCryptoContext;
import org.apache.tsfile.encrypt.segment.LeakageMode;
import org.apache.tsfile.encrypt.segment.NonceAllocator;
import org.apache.tsfile.encrypt.segment.PageIdentity;
import org.apache.tsfile.encrypt.segment.QueryRequirement;
import org.apache.tsfile.encrypt.segment.SecureFormatError;
import org.apache.tsfile.encrypt.segment.SecureFormatException;
import org.apache.tsfile.encrypt.segment.SegmentDescriptor;
import org.apache.tsfile.encrypt.segment.SegmentKind;
import org.apache.tsfile.encrypt.segment.SegmentSelection;
import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.file.metadata.enums.TSEncoding;
import org.apache.tsfile.read.common.block.column.RunLengthEncodedColumn;
import org.apache.tsfile.read.common.block.column.SegmentedColumn;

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

public class RleSegmentAdapterTest {

  private static final byte[] FILE_ID = hex("10112233445566778899aabbccddeeff");
  private static final byte[] ROOT_DEK =
      hex("100102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
  private static final byte[] MEASUREMENT = repeated(32, (byte) 0x6B);
  private static final long FILE_EPOCH = 92;
  private static final int KEY_EPOCH = 1;
  private static final int NONCE_DOMAIN = 0x4d340001;

  @Test
  public void testMaximumRepeatAndBitPackedTailUseExactRangeCover() throws Exception {
    int repeatedCount = TSFileConfig.RLE_MAX_REPEATED_NUM;
    int[] values = new int[repeatedCount + 13];
    Arrays.fill(values, 0, repeatedCount, 7);
    for (int i = repeatedCount; i < values.length; i++) {
      values[i] = 100 + i - repeatedCount;
    }
    byte[] encoded = encodeInt(values);
    PageIdentity identity = identity(0, 0);
    RleSegmentAdapter adapter = new RleSegmentAdapter(TSDataType.INT32, false, false);
    EncodingAnalysis analysis =
        adapter.analyze(ByteBuffer.wrap(encoded), identity, SegmentPolicy.oneNaturalUnit());

    assertEquals(3, analysis.getSegments().size());
    assertEquals(SegmentKind.ENCODING_PREFIX, analysis.getSegments().get(0).getKind());
    assertEquals(repeatedCount, analysis.getSegments().get(1).getLogicalCount());
    assertEquals(13, analysis.getSegments().get(2).getLogicalCount());
    assertArrayEquals(encoded, concatenate(analysis));

    try (FileCryptoContext context = context()) {
      AuthenticatedEncodingPageCodec codec = new AuthenticatedEncodingPageCodec(context);
      AuthenticatedSegmentContainer opened =
          codec.open(seal(codec, analysis, identity, TSDataType.INT32, 1_000), identity);
      AuthenticatedSegmentSelector selector = new AuthenticatedSegmentSelector();
      SegmentSelection full =
          selector.select(opened.getDirectory(), QueryRequirement.builder().build());
      Column fullColumn = codec.openColumns(opened, full, adapter, TSDataType.INT32);
      assertTrue(fullColumn instanceof SegmentedColumn);
      assertTrue(((SegmentedColumn) fullColumn).getSegment(0) instanceof RunLengthEncodedColumn);
      assertEquals(values.length, fullColumn.getPositionCount());
      assertEquals(7, fullColumn.getInt(repeatedCount - 1));
      assertEquals(100, fullColumn.getInt(repeatedCount));

      SegmentSelection boundary =
          selector.select(
              opened.getDirectory(),
              QueryRequirement.builder()
                  .addLogicalRange(repeatedCount, repeatedCount + 1L)
                  .build());
      assertEquals(2, boundary.getSelectedEntries().size());
      assertTrue(boundary.includesOrdinal(0));
      assertTrue(boundary.includesOrdinal(2));
      assertFalse(boundary.includesOrdinal(1));
      Column covered = codec.openColumns(opened, boundary, adapter, TSDataType.INT32);
      assertEquals(13, covered.getPositionCount());
      assertEquals(100, covered.getInt(0));
    }
  }

  @Test
  public void testLongRepeatedRunIsSplitWithoutChangingRleSemantics() throws Exception {
    int[] values = new int[TSFileConfig.RLE_MAX_REPEATED_NUM];
    Arrays.fill(values, 17);
    byte[] encoded = encodeInt(values);
    PageIdentity identity = identity(11, 0);
    RleSegmentAdapter adapter = new RleSegmentAdapter(TSDataType.INT32, false, false);
    EncodingAnalysis analysis =
        adapter.analyze(ByteBuffer.wrap(encoded), identity, SegmentPolicy.targetBytes(4 * 1024));

    List<PlaintextSegmentSpec> dataSegments = new ArrayList<>();
    for (PlaintextSegmentSpec segment : analysis.getSegments()) {
      if (segment.getKind() == SegmentKind.RLE_RUNS) {
        dataSegments.add(segment);
      }
    }
    assertTrue(dataSegments.size() > 1);
    long logicalStart = 0;
    for (PlaintextSegmentSpec segment : dataSegments) {
      assertEquals(logicalStart, segment.getLogicalStart());
      assertTrue(segment.getLogicalCount() <= 4 * 1024);
      logicalStart += segment.getLogicalCount();
    }
    assertEquals(values.length, logicalStart);

    ByteBuffer reconstructed = ByteBuffer.wrap(concatenate(analysis));
    org.apache.tsfile.encoding.decoder.IntRleDecoder legacy =
        new org.apache.tsfile.encoding.decoder.IntRleDecoder();
    for (int value : values) {
      assertTrue(legacy.hasNext(reconstructed));
      assertEquals(value, legacy.readInt(reconstructed));
    }
    assertFalse(legacy.hasNext(reconstructed));

    Column actual =
        roundTrip(
            encoded,
            adapter,
            TSDataType.INT32,
            identity,
            12_000,
            SegmentPolicy.targetBytes(4 * 1024));
    assertEquals(values.length, actual.getPositionCount());
    assertTrue(actual instanceof SegmentedColumn);
    for (int position = 0; position < values.length; position += 997) {
      assertEquals(17, actual.getInt(position));
    }
  }

  @Test
  public void testTimePredicateSelectsOneRepeatedRunWithoutExpansion() throws Exception {
    long[] values = new long[60];
    Arrays.fill(values, 0, 20, 100);
    Arrays.fill(values, 20, 40, 1_000);
    Arrays.fill(values, 40, 60, 2_000);
    byte[] encoded = encodeLong(values);
    PageIdentity identity = identity(1, 0);
    RleSegmentAdapter adapter = new RleSegmentAdapter(TSDataType.TIMESTAMP, false, true);
    EncodingAnalysis analysis =
        adapter.analyze(ByteBuffer.wrap(encoded), identity, SegmentPolicy.oneNaturalUnit());

    try (FileCryptoContext context = context()) {
      AuthenticatedEncodingPageCodec codec = new AuthenticatedEncodingPageCodec(context);
      AuthenticatedSegmentContainer opened =
          codec.open(seal(codec, analysis, identity, TSDataType.TIMESTAMP, 2_000), identity);
      SegmentSelection selection =
          new AuthenticatedSegmentSelector()
              .select(
                  opened.getDirectory(),
                  QueryRequirement.builder().addTimeRange(900, 1_100).build());
      assertEquals(2, selection.getSelectedEntries().size());
      Column column = codec.openColumns(opened, selection, adapter, TSDataType.TIMESTAMP);
      assertTrue(column instanceof RunLengthEncodedColumn);
      assertEquals(20, column.getPositionCount());
      assertEquals(1_000, column.getLong(0));
    }
  }

  @Test
  public void testAlignedBitmapAndAllLegalPrimitiveTypesUseOneContract() throws Exception {
    int rowCount = 32;
    byte[] bitmap = new byte[(rowCount + Byte.SIZE - 1) / Byte.SIZE];
    List<Integer> nonNull = new ArrayList<>();
    for (int row = 0; row < rowCount; row++) {
      if (row % 4 != 0) {
        bitmap[row / Byte.SIZE] |= (byte) (0x80 >>> (row % Byte.SIZE));
        nonNull.add(row * 3);
      }
    }
    int[] nonNullValues = nonNull.stream().mapToInt(Integer::intValue).toArray();
    byte[] aligned = alignedPage(rowCount, bitmap, encodeInt(nonNullValues));
    PageIdentity alignedIdentity = identity(2, 1);
    RleSegmentAdapter alignedAdapter = new RleSegmentAdapter(TSDataType.INT32, true, false);
    EncodingAnalysis alignedAnalysis =
        alignedAdapter.analyze(
            ByteBuffer.wrap(aligned), alignedIdentity, SegmentPolicy.oneNaturalUnit());
    assertArrayEquals(aligned, concatenate(alignedAnalysis));
    assertEquals(SegmentKind.ALIGNED_BITMAP, alignedAnalysis.getSegments().get(0).getKind());

    try (FileCryptoContext context = context()) {
      AuthenticatedEncodingPageCodec codec = new AuthenticatedEncodingPageCodec(context);
      AuthenticatedSegmentContainer opened =
          codec.open(
              seal(codec, alignedAnalysis, alignedIdentity, TSDataType.INT32, 3_000),
              alignedIdentity);
      SegmentSelection bitmapSelection =
          new AuthenticatedSegmentSelector()
              .select(
                  opened.getDirectory(),
                  QueryRequirement.builder()
                      .metadataOnly()
                      .requireDependency(SegmentKind.ALIGNED_BITMAP)
                      .build());
      ByteBuffer verifiedBitmap =
          codec.openDependency(opened, bitmapSelection, SegmentKind.ALIGNED_BITMAP);
      RleSegmentAdapter.ValueRange range =
          RleSegmentAdapter.alignedRowsToValues(verifiedBitmap, 8, 16);
      assertEquals(6, range.getStart());
      assertEquals(6, range.getCount());
    }

    boolean[] booleans = new boolean[] {true, true, true, true, true, true, true, true, false};
    assertBooleanRoundTrip(booleans, identity(3, 0), 4_000);
    assertIntRoundTrip(
        TSDataType.INT32, new int[] {4, 4, 4, 4, 4, 4, 4, 4, 9}, identity(4, 0), 5_000);
    assertIntRoundTrip(TSDataType.DATE, new int[] {10, 11, 12, 13, 14}, identity(5, 0), 6_000);
    assertLongRoundTrip(
        TSDataType.INT64, new long[] {9, 9, 9, 9, 9, 9, 9, 9, 12}, identity(6, 0), 7_000);
  }

  @Test
  public void testFloatAndDoubleFallbackMatchExistingDecoder() throws Exception {
    List<Float> floatValues = new ArrayList<>();
    for (int i = 0; i < 40; i++) {
      floatValues.add(i < 12 ? 300_000F : i * 1.25F);
    }
    floatValues.set(20, Float.NaN);
    floatValues.set(30, Float.MAX_VALUE);
    byte[] encodedFloat = encodeFloat(floatValues, 2);
    Column floatColumn =
        roundTrip(
            encodedFloat,
            new RleSegmentAdapter(TSDataType.FLOAT, false, false),
            TSDataType.FLOAT,
            identity(7, 0),
            8_000);
    FloatDecoder floatReference = new FloatDecoder(TSEncoding.RLE, TSDataType.FLOAT);
    ByteBuffer floatInput = ByteBuffer.wrap(encodedFloat);
    for (int i = 0; i < floatValues.size(); i++) {
      assertEquals(
          Float.floatToIntBits(floatReference.readFloat(floatInput)),
          Float.floatToIntBits(floatColumn.getFloat(i)));
    }

    List<Double> doubleValues = new ArrayList<>();
    for (int i = 0; i < 40; i++) {
      doubleValues.add(i < 16 ? 4.25D : i * 2.5D);
    }
    doubleValues.set(18, Double.NaN);
    doubleValues.set(35, Double.MAX_VALUE);
    byte[] encodedDouble = encodeDouble(doubleValues, 2);
    Column doubleColumn =
        roundTrip(
            encodedDouble,
            new RleSegmentAdapter(TSDataType.DOUBLE, false, false),
            TSDataType.DOUBLE,
            identity(8, 0),
            9_000);
    FloatDecoder doubleReference = new FloatDecoder(TSEncoding.RLE, TSDataType.DOUBLE);
    ByteBuffer doubleInput = ByteBuffer.wrap(encodedDouble);
    for (int i = 0; i < doubleValues.size(); i++) {
      assertEquals(
          Double.doubleToLongBits(doubleReference.readDouble(doubleInput)),
          Double.doubleToLongBits(doubleColumn.getDouble(i)));
    }
  }

  @Test
  public void testGroupedMixedRunsPreserveSignedValuesAndPackedTail() throws Exception {
    int[] integers = new int[81];
    long[] longs = new long[81];
    for (int index = 0; index < integers.length; index++) {
      integers[index] =
          index < 24 ? Integer.MIN_VALUE : index >= 40 && index < 72 ? Integer.MAX_VALUE : index;
      longs[index] =
          index < 24
              ? Long.MIN_VALUE
              : index >= 40 && index < 72 ? Long.MAX_VALUE : (1L << 40) + index;
    }
    Column intColumn =
        roundTrip(
            encodeInt(integers),
            new RleSegmentAdapter(TSDataType.INT32, false, false),
            TSDataType.INT32,
            identity(12, 0),
            13_000,
            SegmentPolicy.targetBytes(4 * 1024));
    Column longColumn =
        roundTrip(
            encodeLong(longs),
            new RleSegmentAdapter(TSDataType.INT64, false, false),
            TSDataType.INT64,
            identity(13, 0),
            14_000,
            SegmentPolicy.targetBytes(4 * 1024));
    assertEquals(integers.length, intColumn.getPositionCount());
    assertEquals(longs.length, longColumn.getPositionCount());
    for (int index = 0; index < integers.length; index++) {
      assertEquals(integers[index], intColumn.getInt(index));
      assertEquals(longs[index], longColumn.getLong(index));
    }
  }

  @Test
  public void testGroupedScaledFloatingPointRunsPreserveValuesAndEncoding() throws Exception {
    List<Float> floats = new ArrayList<>();
    List<Double> doubles = new ArrayList<>();
    for (int index = 0; index < 129; index++) {
      double value = index < 64 ? 1.25 : index < 128 ? -4.5 : 2.75;
      floats.add((float) value);
      doubles.add(value);
    }
    for (TSDataType type : new TSDataType[] {TSDataType.FLOAT, TSDataType.DOUBLE}) {
      byte[] encoded = type == TSDataType.FLOAT ? encodeFloat(floats, 2) : encodeDouble(doubles, 2);
      Column column =
          roundTrip(
              encoded,
              new RleSegmentAdapter(type, false, false),
              type,
              identity(14, 0),
              15_000,
              SegmentPolicy.targetBytes(4 * 1024));
      assertEquals(129, column.getPositionCount());
      assertTrue(column instanceof SegmentedColumn);
      assertTrue(((SegmentedColumn) column).getSegment(0) instanceof RunLengthEncodedColumn);
      for (int index = 0; index < 129; index++) {
        if (type == TSDataType.FLOAT) {
          assertEquals(
              Float.floatToIntBits(floats.get(index)),
              Float.floatToIntBits(column.getFloat(index)));
        } else {
          assertEquals(
              Double.doubleToLongBits(doubles.get(index)),
              Double.doubleToLongBits(column.getDouble(index)));
        }
      }
    }
  }

  @Test
  public void testAuthenticatedMalformedRunPayloadsFailClosed() throws Exception {
    byte[] encoded = encodeInt(new int[] {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13});
    PageIdentity identity = identity(15, 0);
    RleSegmentAdapter adapter = new RleSegmentAdapter(TSDataType.INT32, false, false);
    EncodingAnalysis analysis =
        adapter.analyze(ByteBuffer.wrap(encoded), identity, SegmentPolicy.targetBytes(4 * 1024));
    PlaintextSegmentSpec run = analysis.getSegments().get(1);
    byte[] invalidTail = run.copyPlaintext();
    invalidTail[unsignedVarIntLength(invalidTail, 0)] = 0;
    byte[] truncated = Arrays.copyOf(run.copyPlaintext(), run.getPlaintext().remaining() - 1);
    for (byte[] malformedPayload : new byte[][] {invalidTail, truncated}) {
      List<PlaintextSegmentSpec> segments = new ArrayList<>(analysis.getSegments());
      segments.set(
          1,
          new PlaintextSegmentSpec(
              run.getKind(),
              ByteBuffer.wrap(malformedPayload),
              run.getLogicalStart(),
              run.getLogicalCount(),
              false,
              0,
              0,
              run.getCodecParameter0(),
              run.getCodecParameter1(),
              run.getDependency()));
      EncodingAnalysis malformedAnalysis =
          EncodingAnalysis.losslesslyReframed(
              ByteBuffer.wrap(encoded), segments, analysis.getDependencies(), 13, false, 0, 0);
      try (FileCryptoContext context = context()) {
        AuthenticatedEncodingPageCodec codec = new AuthenticatedEncodingPageCodec(context);
        AuthenticatedSegmentContainer opened =
            codec.open(
                seal(codec, malformedAnalysis, identity, TSDataType.INT32, 16_000), identity);
        SegmentSelection selection =
            new AuthenticatedSegmentSelector()
                .select(opened.getDirectory(), QueryRequirement.builder().build());
        expectError(
            SecureFormatError.MALFORMED_SECURE_FORMAT,
            () -> codec.openColumns(opened, selection, adapter, TSDataType.INT32));
      }
    }
  }

  @Test
  public void testByteTargetCoalescesOnlyWholeRunsAndBoundsTagAmplification() throws Exception {
    int[] values = new int[100_000];
    for (int i = 0; i < values.length; i++) {
      values[i] = i & 1;
    }
    byte[] encoded = encodeInt(values);
    RleSegmentAdapter adapter = new RleSegmentAdapter(TSDataType.INT32, false, false);
    PageIdentity identity = identity(9, 0);
    EncodingAnalysis atomic =
        adapter.analyze(ByteBuffer.wrap(encoded), identity, SegmentPolicy.oneNaturalUnit());
    EncodingAnalysis grouped =
        adapter.analyze(ByteBuffer.wrap(encoded), identity, SegmentPolicy.targetBytes(4 * 1024));

    assertArrayEquals(encoded, concatenate(grouped));
    assertTrue(grouped.getSegments().size() < atomic.getSegments().size());
    assertTrue(grouped.getSegments().size() >= 3);
    double atomicTagRatio = atomic.getSegments().size() * 16.0 / encoded.length;
    double groupedTagRatio = grouped.getSegments().size() * 16.0 / encoded.length;
    assertTrue(groupedTagRatio < atomicTagRatio);

    Column actual =
        roundTrip(
            encoded,
            adapter,
            TSDataType.INT32,
            identity,
            10_000,
            SegmentPolicy.targetBytes(4 * 1024));
    assertEquals(values.length, actual.getPositionCount());
    for (int i = 0; i < values.length; i += 997) {
      assertEquals(values[i], actual.getInt(i));
    }
  }

  @Test
  public void testBitWidthAndRunBoundaryTamperingFailClosed() throws Exception {
    byte[] encoded = encodeInt(new int[] {1, 2, 3, 4, 5});
    PageIdentity identity = identity(10, 0);
    RleSegmentAdapter adapter = new RleSegmentAdapter(TSDataType.INT32, false, false);
    EncodingAnalysis analysis =
        adapter.analyze(ByteBuffer.wrap(encoded), identity, SegmentPolicy.oneNaturalUnit());

    try (FileCryptoContext context = context()) {
      AuthenticatedEncodingPageCodec pageCodec = new AuthenticatedEncodingPageCodec(context);
      AuthenticatedSegmentContainer opened =
          pageCodec.open(seal(pageCodec, analysis, identity, TSDataType.INT32, 11_000), identity);
      EncryptedSegment original = opened.getSegments().get(1);
      SegmentDescriptor descriptor = original.getDescriptor();
      SegmentDescriptor tamperedDescriptor =
          descriptor.toBuilder()
              .codecParameters(descriptor.getCodecParameter0() + 1, descriptor.getCodecParameter1())
              .build();
      expectError(
          SecureFormatError.AUTHENTICATION_FAILED,
          () ->
              new AuthenticatedSegmentCodec(context)
                  .open(new EncryptedSegment(tamperedDescriptor, original.getCiphertext())));
    }

    int lengthBytes = unsignedVarIntLength(encoded, 0);
    byte[] invalidWidth = Arrays.copyOf(encoded, encoded.length);
    invalidWidth[lengthBytes] = 33;
    expectMalformed(adapter, identity, invalidWidth);

    byte[] truncated = Arrays.copyOf(encoded, encoded.length - 1);
    expectMalformed(adapter, identity, truncated);

    byte[] nonCanonicalLength = new byte[encoded.length + 1];
    nonCanonicalLength[0] = (byte) (encoded[0] | 0x80);
    nonCanonicalLength[1] = 0;
    System.arraycopy(encoded, 1, nonCanonicalLength, 2, encoded.length - 1);
    expectMalformed(adapter, identity, nonCanonicalLength);

    int runHeader = lengthBytes + 1;
    int runHeaderBytes = unsignedVarIntLength(encoded, runHeader);
    byte[] invalidTail = Arrays.copyOf(encoded, encoded.length);
    invalidTail[runHeader + runHeaderBytes] = 0;
    expectMalformed(adapter, identity, invalidTail);
  }

  private static Column roundTrip(
      byte[] encoded,
      RleSegmentAdapter adapter,
      TSDataType dataType,
      PageIdentity identity,
      long firstNonce)
      throws Exception {
    return roundTrip(
        encoded, adapter, dataType, identity, firstNonce, SegmentPolicy.oneNaturalUnit());
  }

  private static Column roundTrip(
      byte[] encoded,
      RleSegmentAdapter adapter,
      TSDataType dataType,
      PageIdentity identity,
      long firstNonce,
      SegmentPolicy policy)
      throws Exception {
    EncodingAnalysis analysis = adapter.analyze(ByteBuffer.wrap(encoded), identity, policy);
    try (FileCryptoContext context = context()) {
      AuthenticatedEncodingPageCodec codec = new AuthenticatedEncodingPageCodec(context);
      AuthenticatedSegmentContainer opened =
          codec.open(seal(codec, analysis, identity, dataType, firstNonce), identity);
      SegmentSelection selection =
          new AuthenticatedSegmentSelector()
              .select(opened.getDirectory(), QueryRequirement.builder().build());
      return codec.openColumns(opened, selection, adapter, dataType);
    }
  }

  private static void assertBooleanRoundTrip(
      boolean[] values, PageIdentity identity, long firstNonce) throws Exception {
    Column actual =
        roundTrip(
            encodeBoolean(values),
            new RleSegmentAdapter(TSDataType.BOOLEAN, false, false),
            TSDataType.BOOLEAN,
            identity,
            firstNonce);
    for (int i = 0; i < values.length; i++) {
      assertEquals(values[i], actual.getBoolean(i));
    }
  }

  private static void assertIntRoundTrip(
      TSDataType dataType, int[] values, PageIdentity identity, long firstNonce) throws Exception {
    Column actual =
        roundTrip(
            encodeInt(values),
            new RleSegmentAdapter(dataType, false, false),
            dataType,
            identity,
            firstNonce);
    for (int i = 0; i < values.length; i++) {
      assertEquals(values[i], actual.getInt(i));
    }
  }

  private static void assertLongRoundTrip(
      TSDataType dataType, long[] values, PageIdentity identity, long firstNonce) throws Exception {
    Column actual =
        roundTrip(
            encodeLong(values),
            new RleSegmentAdapter(dataType, false, false),
            dataType,
            identity,
            firstNonce);
    for (int i = 0; i < values.length; i++) {
      assertEquals(values[i], actual.getLong(i));
    }
  }

  private static byte[] encodeBoolean(boolean[] values) throws Exception {
    IntRleEncoder encoder = new IntRleEncoder();
    ByteArrayOutputStream output = new ByteArrayOutputStream();
    for (boolean value : values) {
      encoder.encode(value, output);
    }
    encoder.flush(output);
    return output.toByteArray();
  }

  private static byte[] encodeInt(int[] values) throws Exception {
    IntRleEncoder encoder = new IntRleEncoder();
    ByteArrayOutputStream output = new ByteArrayOutputStream();
    for (int value : values) {
      encoder.encode(value, output);
    }
    encoder.flush(output);
    return output.toByteArray();
  }

  private static byte[] encodeLong(long[] values) throws Exception {
    LongRleEncoder encoder = new LongRleEncoder();
    ByteArrayOutputStream output = new ByteArrayOutputStream();
    for (long value : values) {
      encoder.encode(value, output);
    }
    encoder.flush(output);
    return output.toByteArray();
  }

  private static byte[] encodeFloat(List<Float> values, int maxPointNumber) throws Exception {
    FloatEncoder encoder = new FloatEncoder(TSEncoding.RLE, TSDataType.FLOAT, maxPointNumber);
    ByteArrayOutputStream output = new ByteArrayOutputStream();
    for (float value : values) {
      encoder.encode(value, output);
    }
    encoder.flush(output);
    return output.toByteArray();
  }

  private static byte[] encodeDouble(List<Double> values, int maxPointNumber) throws Exception {
    FloatEncoder encoder = new FloatEncoder(TSEncoding.RLE, TSDataType.DOUBLE, maxPointNumber);
    ByteArrayOutputStream output = new ByteArrayOutputStream();
    for (double value : values) {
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

  private static int unsignedVarIntLength(byte[] value, int offset) {
    int length = 1;
    while ((value[offset + length - 1] & 0x80) != 0) {
      length++;
    }
    return length;
  }

  private static void expectMalformed(
      RleSegmentAdapter adapter, PageIdentity identity, byte[] encoded) throws Exception {
    expectError(
        SecureFormatError.MALFORMED_SECURE_FORMAT,
        () -> adapter.analyze(ByteBuffer.wrap(encoded), identity, SegmentPolicy.oneNaturalUnit()));
  }

  private static ByteBuffer seal(
      AuthenticatedEncodingPageCodec codec,
      EncodingAnalysis analysis,
      PageIdentity identity,
      TSDataType dataType,
      long firstNonce) {
    return codec
        .seal(
            analysis,
            identity,
            new NonceAllocator(KEY_EPOCH, NONCE_DOMAIN, firstNonce, firstNonce + 10_000),
            Byte.toUnsignedInt(TSEncoding.RLE.serialize()),
            Byte.toUnsignedInt(dataType.getType()),
            0,
            0,
            LeakageMode.STRICT)
        .getContainer();
  }

  private static PageIdentity identity(int pageOrdinal, int columnOrdinal) {
    return new PageIdentity(FILE_ID, FILE_EPOCH, 1, 0, 0, pageOrdinal, columnOrdinal, MEASUREMENT);
  }

  private static FileCryptoContext context() {
    FileCryptoContext context = new FileCryptoContext(FILE_ID, FILE_EPOCH, ROOT_DEK);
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
