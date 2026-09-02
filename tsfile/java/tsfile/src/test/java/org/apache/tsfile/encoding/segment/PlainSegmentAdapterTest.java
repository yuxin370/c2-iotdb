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
import org.apache.tsfile.encoding.encoder.PlainEncoder;
import org.apache.tsfile.encrypt.segment.AuthenticatedSegmentContainer;
import org.apache.tsfile.encrypt.segment.AuthenticatedSegmentSelector;
import org.apache.tsfile.encrypt.segment.FileCryptoContext;
import org.apache.tsfile.encrypt.segment.LeakageMode;
import org.apache.tsfile.encrypt.segment.NonceAllocator;
import org.apache.tsfile.encrypt.segment.PageIdentity;
import org.apache.tsfile.encrypt.segment.QueryRequirement;
import org.apache.tsfile.encrypt.segment.SecureFormatError;
import org.apache.tsfile.encrypt.segment.SecureFormatException;
import org.apache.tsfile.encrypt.segment.SegmentKind;
import org.apache.tsfile.encrypt.segment.SegmentSelection;
import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.file.metadata.enums.TSEncoding;

import org.junit.Test;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.util.Arrays;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

public class PlainSegmentAdapterTest {

  private static final byte[] FILE_ID = hex("20112233445566778899aabbccddeeff");
  private static final byte[] ROOT_DEK =
      hex("200102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
  private static final byte[] MEASUREMENT = repeated(32, (byte) 0x6C);
  private static final long FILE_EPOCH = 93;
  private static final int KEY_EPOCH = 1;
  private static final int NONCE_DOMAIN = 0x4d340002;

  @Test
  public void testLogicalRangeOpensOnlyIntersectingPlainValues() throws Exception {
    int[] values = {-1, 0, 127, 128, Integer.MAX_VALUE};
    byte[] encoded = encodeInts(values);
    PageIdentity identity = identity(0, 0);
    PlainSegmentAdapter adapter = new PlainSegmentAdapter(TSDataType.INT32, false, false);
    EncodingAnalysis analysis =
        adapter.analyze(
            ByteBuffer.wrap(encoded),
            identity,
            new SegmentPolicy(
                2,
                SegmentPolicy.DEFAULT_MAX_PAGE_BYTES,
                SegmentPolicy.DEFAULT_MAX_LOGICAL_POSITIONS));

    assertEquals(3, analysis.getSegments().size());
    assertEquals(SegmentKind.PLAIN_VALUES, analysis.getSegments().get(0).getKind());
    assertArrayEquals(encoded, concatenate(analysis));

    try (FileCryptoContext context = context()) {
      AuthenticatedEncodingPageCodec codec = new AuthenticatedEncodingPageCodec(context);
      AuthenticatedSegmentContainer opened =
          codec.open(seal(codec, analysis, identity, TSDataType.INT32, 1_000), identity);
      SegmentSelection selection =
          new AuthenticatedSegmentSelector()
              .select(
                  opened.getDirectory(), QueryRequirement.builder().addLogicalRange(2, 4).build());
      assertEquals(1, selection.getSelectedEntries().size());
      assertFalse(selection.includesOrdinal(0));
      assertTrue(selection.includesOrdinal(1));
      Column column = codec.openColumns(opened, selection, adapter, TSDataType.INT32);
      assertEquals(2, column.getPositionCount());
      assertEquals(127, column.getInt(0));
      assertEquals(128, column.getInt(1));
    }
  }

  @Test
  public void testPlainTimeSegmentsCarryExactRanges() throws Exception {
    long[] times = {10, 20, 30};
    byte[] encoded = encodeLongs(times);
    PageIdentity identity = identity(1, 0);
    PlainSegmentAdapter adapter = new PlainSegmentAdapter(TSDataType.TIMESTAMP, false, true);
    EncodingAnalysis analysis =
        adapter.analyze(ByteBuffer.wrap(encoded), identity, SegmentPolicy.oneNaturalUnit());

    try (FileCryptoContext context = context()) {
      AuthenticatedEncodingPageCodec codec = new AuthenticatedEncodingPageCodec(context);
      AuthenticatedSegmentContainer opened =
          codec.open(seal(codec, analysis, identity, TSDataType.TIMESTAMP, 2_000), identity);
      SegmentSelection selection =
          new AuthenticatedSegmentSelector()
              .select(
                  opened.getDirectory(), QueryRequirement.builder().addTimeRange(20, 20).build());
      assertEquals(1, selection.getSelectedEntries().size());
      Column column = codec.openColumns(opened, selection, adapter, TSDataType.TIMESTAMP);
      assertEquals(1, column.getPositionCount());
      assertEquals(20, column.getLong(0));
    }
  }

  @Test
  public void testRejectsNonCanonicalPlainVarInt() {
    PlainSegmentAdapter adapter = new PlainSegmentAdapter(TSDataType.INT32, false, false);
    SecureFormatException failure =
        assertThrows(
            SecureFormatException.class,
            () ->
                adapter.analyze(
                    ByteBuffer.wrap(new byte[] {(byte) 0x80, 0}),
                    identity(2, 0),
                    SegmentPolicy.oneNaturalUnit()));
    assertEquals(SecureFormatError.MALFORMED_SECURE_FORMAT, failure.getError());
  }

  @Test
  public void testProductionDispatchCoversPlainTypes() {
    assertTrue(
        EncodingSegmentAdapters.create(TSEncoding.PLAIN, TSDataType.BLOB, false, false)
            instanceof PlainSegmentAdapter);
    assertEquals(
        null, EncodingSegmentAdapters.create(TSEncoding.PLAIN, TSDataType.VECTOR, false, false));
  }

  private static byte[] encodeInts(int[] values) {
    PlainEncoder encoder = new PlainEncoder(TSDataType.INT32, 0);
    ByteArrayOutputStream output = new ByteArrayOutputStream();
    for (int value : values) {
      encoder.encode(value, output);
    }
    return output.toByteArray();
  }

  private static byte[] encodeLongs(long[] values) {
    PlainEncoder encoder = new PlainEncoder(TSDataType.TIMESTAMP, 0);
    ByteArrayOutputStream output = new ByteArrayOutputStream();
    for (long value : values) {
      encoder.encode(value, output);
    }
    return output.toByteArray();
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
            Byte.toUnsignedInt(TSEncoding.PLAIN.serialize()),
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

  private static byte[] repeated(int length, byte value) {
    byte[] result = new byte[length];
    Arrays.fill(result, value);
    return result;
  }

  private static byte[] hex(String value) {
    byte[] result = new byte[value.length() / 2];
    for (int index = 0; index < result.length; index++) {
      result[index] = (byte) Integer.parseInt(value.substring(index * 2, index * 2 + 2), 16);
    }
    return result;
  }
}
