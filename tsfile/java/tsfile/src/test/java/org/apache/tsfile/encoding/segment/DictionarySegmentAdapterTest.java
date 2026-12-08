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
import org.apache.tsfile.encoding.encoder.DictionaryEncoder;
import org.apache.tsfile.encoding.encoder.IntRleEncoder;
import org.apache.tsfile.encrypt.segment.AuthenticatedSegmentCodec;
import org.apache.tsfile.encrypt.segment.AuthenticatedSegmentContainer;
import org.apache.tsfile.encrypt.segment.AuthenticatedSegmentSelector;
import org.apache.tsfile.encrypt.segment.DirectoryDependency;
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
import org.apache.tsfile.read.common.block.column.RunLengthEncodedColumn;
import org.apache.tsfile.utils.Binary;
import org.apache.tsfile.utils.ReadWriteForEncodingUtils;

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

public class DictionarySegmentAdapterTest {

  @Test
  public void testFixedLogicalSegmentsRoundTripReframedIds() throws Exception {
    List<Binary> values = alternatingValues(8192);
    PageIdentity identity = identity(0, 0);
    DictionarySegmentAdapter adapter = new DictionarySegmentAdapter(TSDataType.TEXT, false);
    EncodingAnalysis analysis =
        adapter.analyze(
            ByteBuffer.wrap(encode(values)),
            identity,
            new SegmentPolicy(
                Integer.MAX_VALUE,
                0,
                256,
                SegmentPolicy.DEFAULT_MAX_PAGE_BYTES,
                SegmentPolicy.DEFAULT_MAX_LOGICAL_POSITIONS));
    assertFalse(analysis.isBytePreserving());
    try (FileCryptoContext context = context(null)) {
      AuthenticatedEncodingPageCodec codec = new AuthenticatedEncodingPageCodec(context);
      AuthenticatedSegmentContainer opened =
          codec.open(seal(codec, analysis, identity, TSDataType.TEXT, 1000), identity);
      ByteBuffer reconstructed = codec.openExactEncodedPage(opened, identity);
      org.apache.tsfile.encoding.decoder.DictionaryDecoder legacy =
          new org.apache.tsfile.encoding.decoder.DictionaryDecoder();
      for (Binary value : values) {
        assertTrue(legacy.hasNext(reconstructed));
        assertEquals(value, legacy.readBinary(reconstructed));
      }
      assertFalse(legacy.hasNext(reconstructed));
      Column full =
          codec.openColumns(
              opened,
              new AuthenticatedSegmentSelector()
                  .select(opened.getDirectory(), QueryRequirement.builder().build()),
              adapter,
              TSDataType.TEXT);
      assertEquals(values.size(), full.getPositionCount());
      for (int i = 0; i < values.size(); i++) assertEquals(values.get(i), full.getBinary(i));
    }
  }

  private static final byte[] FILE_ID = hex("30112233445566778899aabbccddeeff");
  private static final byte[] ROOT_DEK =
      hex("300102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
  private static final byte[] MEASUREMENT = repeated(32, (byte) 0x4D);
  private static final long FILE_EPOCH = 95;
  private static final int KEY_EPOCH = 1;
  private static final int NONCE_DOMAIN = 0x4d350001;

  @Test
  public void testSharedDictionarySurvivesDependencyCloseAndIsIsolatedAcrossPages()
      throws Exception {
    DictionarySegmentAdapter adapter = new DictionarySegmentAdapter(TSDataType.TEXT, false);
    List<Column> columns = new ArrayList<>();
    for (int page = 0; page < 2; page++) {
      List<Binary> values = new ArrayList<>();
      addRepeated(values, binary("first-" + page), 20);
      addRepeated(values, binary("second-" + page), 20);
      addRepeated(values, binary("first-" + page), 20);
      PageIdentity identity = identity(page, 0);
      EncodingAnalysis analysis =
          adapter.analyze(
              ByteBuffer.wrap(encode(values)), identity, SegmentPolicy.oneNaturalUnit());
      try (FileCryptoContext context = context(null)) {
        AuthenticatedEncodingPageCodec codec = new AuthenticatedEncodingPageCodec(context);
        AuthenticatedSegmentContainer opened =
            codec.open(seal(codec, analysis, identity, TSDataType.TEXT, 1000), identity);
        columns.add(
            codec.openColumns(
                opened,
                new AuthenticatedSegmentSelector().selectAll(opened.getDirectory()),
                adapter,
                TSDataType.TEXT));
      }
    }
    for (int page = 0; page < 2; page++) {
      Column column = columns.get(page);
      assertEquals(60, column.getPositionCount());
      for (int i = 0; i < 60; i++) {
        assertEquals(
            binary((i >= 20 && i < 40 ? "second-" : "first-") + page), column.getBinary(i));
      }
      // Repeated IDs in independently authenticated runs share the owned dictionary values.
      org.junit.Assert.assertSame(column.getBinary(0), column.getBinary(40));
    }
  }

  @Test
  public void testLogicalRangeLoadsTransitiveMapAndPrefixAndPreservesRun() throws Exception {
    List<Binary> values = new ArrayList<>();
    addRepeated(values, binary("alpha"), 20);
    addRepeated(values, binary("beta"), 20);
    for (int i = 0; i < 13; i++) {
      values.add(binary("tail-" + i));
    }
    byte[] encoded = encode(values);
    PageIdentity identity = identity(0, 0);
    DictionarySegmentAdapter adapter = new DictionarySegmentAdapter(TSDataType.TEXT, false);
    EncodingAnalysis analysis =
        adapter.analyze(ByteBuffer.wrap(encoded), identity, SegmentPolicy.oneNaturalUnit());

    assertEquals(SegmentKind.DICT_VALUES, analysis.getSegments().get(0).getKind());
    assertEquals(SegmentKind.ENCODING_PREFIX, analysis.getSegments().get(1).getKind());
    assertEquals(SegmentKind.DICT_IDS, analysis.getSegments().get(2).getKind());
    assertEquals(0, analysis.getSegments().get(2).getLogicalStart());
    assertEquals(20, analysis.getSegments().get(3).getLogicalStart());
    assertArrayEquals(encoded, concatenate(analysis));
    assertEquals(2, analysis.getDependencies().size());

    try (FileCryptoContext context = context(null)) {
      AuthenticatedEncodingPageCodec codec = new AuthenticatedEncodingPageCodec(context);
      AuthenticatedSegmentContainer opened =
          codec.open(seal(codec, analysis, identity, TSDataType.TEXT, 1_000), identity);
      SegmentSelection selection =
          new AuthenticatedSegmentSelector()
              .select(
                  opened.getDirectory(),
                  QueryRequirement.builder().addLogicalRange(20, 21).build());
      assertEquals(3, selection.getSelectedEntries().size());
      assertTrue(selection.includesOrdinal(0));
      assertTrue(selection.includesOrdinal(1));
      assertTrue(selection.includesOrdinal(3));
      assertFalse(selection.includesOrdinal(2));
      Column selected = codec.openColumns(opened, selection, adapter, TSDataType.TEXT);
      assertTrue(selected instanceof RunLengthEncodedColumn);
      assertEquals(20, selected.getPositionCount());
      assertEquals(binary("beta"), selected.getBinary(0));

      Column full =
          codec.openColumns(
              opened,
              new AuthenticatedSegmentSelector()
                  .select(opened.getDirectory(), QueryRequirement.builder().build()),
              adapter,
              TSDataType.TEXT);
      assertEquals(values.size(), full.getPositionCount());
      boolean foundDictionary = full instanceof DictionaryColumn;
      for (int i = 0; i < values.size(); i++) {
        assertEquals(values.get(i), full.getBinary(i));
      }
      if (full instanceof org.apache.tsfile.read.common.block.column.SegmentedColumn) {
        org.apache.tsfile.read.common.block.column.SegmentedColumn segmented =
            (org.apache.tsfile.read.common.block.column.SegmentedColumn) full;
        for (int i = 0; i < segmented.getSegmentCount(); i++) {
          foundDictionary |= segmented.getSegment(i) instanceof DictionaryColumn;
        }
      }
      assertTrue(foundDictionary);
    }
  }

  @Test
  public void testCountUsesOnlyAuthenticatedDirectoryAndOpensNoDictionaryOrIds() throws Exception {
    List<Binary> values = alternatingValues(1_000);
    byte[] encoded = encode(values);
    PageIdentity identity = identity(1, 0);
    DictionarySegmentAdapter adapter = new DictionarySegmentAdapter(TSDataType.TEXT, false);
    EncodingAnalysis analysis =
        adapter.analyze(ByteBuffer.wrap(encoded), identity, SegmentPolicy.targetBytes(4 * 1024));
    InMemorySecureTelemetry telemetry = new InMemorySecureTelemetry();

    try (FileCryptoContext context = context(telemetry)) {
      AuthenticatedEncodingPageCodec codec = new AuthenticatedEncodingPageCodec(context);
      AuthenticatedSegmentContainer opened =
          codec.open(seal(codec, analysis, identity, TSDataType.TEXT, 2_000), identity);
      SegmentSelection countOnly =
          new AuthenticatedSegmentSelector()
              .select(opened.getDirectory(), QueryRequirement.builder().metadataOnly().build());
      assertTrue(countOnly.getSelectedEntries().isEmpty());
      assertEquals(values.size(), opened.getDirectory().getLogicalCount());
      assertEquals(0, telemetry.snapshot().getObjectCount(SecureTelemetry.Event.SEGMENT_OPENED));
    }
  }

  @Test
  public void testAlignedStringMapsRowsAndRoundTrips() throws Exception {
    int rowCount = 40;
    byte[] bitmap = new byte[(rowCount + Byte.SIZE - 1) / Byte.SIZE];
    List<Binary> values = new ArrayList<>();
    for (int row = 0; row < rowCount; row++) {
      if (row % 5 != 0) {
        bitmap[row / Byte.SIZE] |= (byte) (0x80 >>> (row % Byte.SIZE));
        values.add(binary("value-" + (row % 3)));
      }
    }
    byte[] page = alignedPage(rowCount, bitmap, encode(values));
    PageIdentity identity = identity(2, 1);
    DictionarySegmentAdapter adapter = new DictionarySegmentAdapter(TSDataType.STRING, true);
    EncodingAnalysis analysis =
        adapter.analyze(ByteBuffer.wrap(page), identity, SegmentPolicy.oneNaturalUnit());
    assertArrayEquals(page, concatenate(analysis));
    assertEquals(SegmentKind.ALIGNED_BITMAP, analysis.getSegments().get(0).getKind());
    assertEquals(3, analysis.getDependencies().size());

    try (FileCryptoContext context = context(null)) {
      AuthenticatedEncodingPageCodec codec = new AuthenticatedEncodingPageCodec(context);
      AuthenticatedSegmentContainer opened =
          codec.open(seal(codec, analysis, identity, TSDataType.STRING, 3_000), identity);
      SegmentSelection bitmapSelection =
          new AuthenticatedSegmentSelector()
              .select(
                  opened.getDirectory(),
                  QueryRequirement.builder()
                      .metadataOnly()
                      .requireDependency(SegmentKind.ALIGNED_BITMAP)
                      .build());
      DictionarySegmentAdapter.ValueRange range =
          DictionarySegmentAdapter.alignedRowsToIds(
              codec.openDependency(opened, bitmapSelection, SegmentKind.ALIGNED_BITMAP), 10, 20);
      assertEquals(8, range.getStart());
      assertEquals(8, range.getCount());

      Column actual =
          codec.openColumns(
              opened,
              new AuthenticatedSegmentSelector()
                  .select(opened.getDirectory(), QueryRequirement.builder().build()),
              adapter,
              TSDataType.STRING);
      assertEquals(values.size(), actual.getPositionCount());
      for (int i = 0; i < values.size(); i++) {
        assertEquals(values.get(i), actual.getBinary(i));
      }
    }
  }

  @Test
  public void testReplacementMissingDependencyAndDescriptorTamperFailClosed() throws Exception {
    byte[] encoded = encode(alternatingValues(64));
    byte[] reordered = encode(reversedEncounterOrderValues(64));
    PageIdentity identity = identity(3, 0);
    PageIdentity replacementIdentity = identity(4, 0);
    DictionarySegmentAdapter adapter = new DictionarySegmentAdapter(TSDataType.TEXT, false);
    EncodingAnalysis analysis =
        adapter.analyze(ByteBuffer.wrap(encoded), identity, SegmentPolicy.oneNaturalUnit());
    EncodingAnalysis replacementAnalysis =
        adapter.analyze(
            ByteBuffer.wrap(reordered), replacementIdentity, SegmentPolicy.oneNaturalUnit());

    try (FileCryptoContext context = context(null)) {
      AuthenticatedEncodingPageCodec codec = new AuthenticatedEncodingPageCodec(context);
      AuthenticatedSegmentContainer opened =
          codec.open(seal(codec, analysis, identity, TSDataType.TEXT, 4_000), identity);
      AuthenticatedSegmentContainer replacementOpened =
          codec.open(
              seal(codec, replacementAnalysis, replacementIdentity, TSDataType.TEXT, 5_000),
              replacementIdentity);
      AuthenticatedSegmentCodec segmentCodec = new AuthenticatedSegmentCodec(context);
      DirectoryDependency originalMapDependency = dependency(opened, SegmentKind.DICT_VALUES);
      try (VerifiedCompressedSegment replacementMap =
              segmentCodec.open(replacementOpened.getSegments().get(0));
          VerifiedDependencySet dependencies = new VerifiedDependencySet()) {
        expectError(
            SecureFormatError.DEPENDENCY_FAILED,
            () -> dependencies.add(originalMapDependency, replacementMap));
      }

      EncryptedSegment ids = opened.getSegments().get(opened.getSegments().size() - 1);
      try (VerifiedCompressedSegment verifiedIds = segmentCodec.open(ids);
          VerifiedDependencySet missing = new VerifiedDependencySet()) {
        expectError(
            SecureFormatError.DEPENDENCY_FAILED, () -> adapter.toColumn(verifiedIds, missing));
      }

      SegmentDescriptor descriptor = ids.getDescriptor();
      SegmentDescriptor wrongDictionaryVersion =
          descriptor.toBuilder().dependencyVersion(descriptor.getDependencyVersion() + 1).build();
      expectError(
          SecureFormatError.AUTHENTICATION_FAILED,
          () ->
              segmentCodec.open(new EncryptedSegment(wrongDictionaryVersion, ids.getCiphertext())));

      SegmentDescriptor tamperedDescriptor =
          descriptor.toBuilder().dependencyRoot(repeated(32, (byte) 0x33)).build();
      expectError(
          SecureFormatError.AUTHENTICATION_FAILED,
          () -> segmentCodec.open(new EncryptedSegment(tamperedDescriptor, ids.getCiphertext())));

      EncryptedSegment map = opened.getSegments().get(0);
      byte[] tamperedCiphertext = bytes(map.getCiphertext());
      tamperedCiphertext[0] ^= 1;
      expectError(
          SecureFormatError.AUTHENTICATION_FAILED,
          () ->
              segmentCodec.open(
                  new EncryptedSegment(map.getDescriptor(), ByteBuffer.wrap(tamperedCiphertext))));
    }
  }

  @Test
  public void testIdOverflowNonCanonicalMapAndTruncationAreRejected() throws Exception {
    PageIdentity identity = identity(5, 0);
    DictionarySegmentAdapter adapter = new DictionarySegmentAdapter(TSDataType.TEXT, false);

    ByteArrayOutputStream invalidId = new ByteArrayOutputStream();
    ReadWriteForEncodingUtils.writeVarInt(1, invalidId);
    ReadWriteForEncodingUtils.writeVarInt(1, invalidId);
    invalidId.write('x');
    IntRleEncoder idEncoder = new IntRleEncoder();
    idEncoder.encode(1, invalidId);
    idEncoder.flush(invalidId);
    expectMalformed(adapter, identity, invalidId.toByteArray());

    byte[] valid = encode(alternatingValues(16));
    byte[] nonCanonicalMapCount = new byte[valid.length + 1];
    nonCanonicalMapCount[0] = (byte) (valid[0] | 0x80);
    nonCanonicalMapCount[1] = 0;
    System.arraycopy(valid, 1, nonCanonicalMapCount, 2, valid.length - 1);
    expectMalformed(adapter, identity, nonCanonicalMapCount);
    expectMalformed(adapter, identity, Arrays.copyOf(valid, valid.length - 1));
  }

  private static byte[] encode(List<Binary> values) {
    DictionaryEncoder encoder = new DictionaryEncoder();
    ByteArrayOutputStream output = new ByteArrayOutputStream();
    for (Binary value : values) {
      encoder.encode(value, output);
    }
    encoder.flush(output);
    return output.toByteArray();
  }

  private static List<Binary> alternatingValues(int count) {
    List<Binary> values = new ArrayList<>();
    for (int i = 0; i < count; i++) {
      values.add(binary("entry-" + (i % 4)));
    }
    return values;
  }

  private static List<Binary> reversedEncounterOrderValues(int count) {
    List<Binary> values = new ArrayList<>();
    for (int i = 0; i < count; i++) {
      values.add(binary("entry-" + (3 - i % 4)));
    }
    return values;
  }

  private static void addRepeated(List<Binary> values, Binary value, int count) {
    for (int i = 0; i < count; i++) {
      values.add(value);
    }
  }

  private static Binary binary(String value) {
    return new Binary(value, TSFileConfig.STRING_CHARSET);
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

  private static DirectoryDependency dependency(
      AuthenticatedSegmentContainer container, SegmentKind kind) {
    for (DirectoryDependency dependency : container.getDirectory().getDependencies()) {
      if (dependency.getKind() == kind) {
        return dependency;
      }
    }
    throw new AssertionError("Missing dependency " + kind);
  }

  private static byte[] bytes(ByteBuffer input) {
    byte[] value = new byte[input.remaining()];
    input.duplicate().get(value);
    return value;
  }

  private static void expectMalformed(
      DictionarySegmentAdapter adapter, PageIdentity identity, byte[] encoded) throws Exception {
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
            Byte.toUnsignedInt(TSEncoding.DICTIONARY.serialize()),
            Byte.toUnsignedInt(dataType.getType()),
            0,
            0,
            LeakageMode.STRICT)
        .getContainer();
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
