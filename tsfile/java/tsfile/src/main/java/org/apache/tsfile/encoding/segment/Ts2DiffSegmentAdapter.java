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
import org.apache.tsfile.encoding.decoder.DeltaBinaryDecoder;
import org.apache.tsfile.encrypt.segment.DirectoryDependency;
import org.apache.tsfile.encrypt.segment.PageIdentity;
import org.apache.tsfile.encrypt.segment.SecureFormatError;
import org.apache.tsfile.encrypt.segment.SecureFormatException;
import org.apache.tsfile.encrypt.segment.SegmentDescriptor;
import org.apache.tsfile.encrypt.segment.SegmentKind;
import org.apache.tsfile.encrypt.segment.VerifiedCompressedSegment;
import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.file.metadata.enums.TSEncoding;
import org.apache.tsfile.read.common.block.column.DeltaEncodedColumn;
import org.apache.tsfile.read.common.block.column.DoubleColumn;
import org.apache.tsfile.read.common.block.column.FloatColumn;
import org.apache.tsfile.read.common.block.column.SegmentedColumnBuilder;

import java.io.IOException;
import java.nio.BufferUnderflowException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/** Production CCDB-AS-1.0 adapter for complete TS_2DIFF restart packs. */
public final class Ts2DiffSegmentAdapter implements EncodingSegmentAdapter {

  private static final int ALIGNED_MASK = 0x80;
  private static final int FLOAT_OVERFLOW_WITHOUT_RAW = Integer.MAX_VALUE;
  private static final int FLOAT_OVERFLOW_WITH_RAW = Integer.MAX_VALUE - 1;
  private static final int ENCODING_ID = Byte.toUnsignedInt(TSEncoding.TS_2DIFF.serialize());

  private final TSDataType dataType;
  private final boolean aligned;
  private final boolean timePage;
  private final TSDataType primitiveType;

  public Ts2DiffSegmentAdapter(TSDataType dataType, boolean aligned, boolean timePage) {
    if (!isSupported(dataType)
        || (timePage && aligned)
        || (timePage && dataType != TSDataType.INT64 && dataType != TSDataType.TIMESTAMP)) {
      malformed();
    }
    this.dataType = dataType;
    this.aligned = aligned;
    this.timePage = timePage;
    this.primitiveType = primitiveType(dataType);
  }

  @Override
  public EncodingAnalysis analyze(
      ByteBuffer originalEncodedPage, PageIdentity pageIdentity, SegmentPolicy policy) {
    if (originalEncodedPage == null || pageIdentity == null || policy == null) {
      malformed();
    }
    ByteBuffer original = originalEncodedPage.slice().order(ByteOrder.BIG_ENDIAN);
    if (!original.hasRemaining() || original.remaining() > policy.getMaxPageBytes()) {
      malformed();
    }

    try {
      ByteBuffer parser = original.duplicate().order(ByteOrder.BIG_ENDIAN);
      Slice alignedPrefix = null;
      int rowCount = -1;
      int nonNullCount = -1;
      if (aligned) {
        int prefixStart = parser.position();
        rowCount = parser.getInt();
        if (rowCount < 0 || rowCount > policy.getMaxLogicalPositions()) {
          malformed();
        }
        int bitmapLength = checkedBitmapLength(rowCount, false);
        requireRemaining(parser, bitmapLength);
        nonNullCount = countAlignedValues(parser, bitmapLength, rowCount);
        parser.position(parser.position() + bitmapLength);
        alignedPrefix = new Slice(prefixStart, parser.position() - prefixStart);
      }

      Slice encodingPrefix = null;
      FloatMetadata floatMetadata = null;
      if (isFloatingPoint(dataType)) {
        int prefixStart = parser.position();
        floatMetadata = readFloatMetadata(parser, policy.getMaxLogicalPositions());
        encodingPrefix = new Slice(prefixStart, parser.position() - prefixStart);
      }

      List<Pack> packs = readPacks(parser, original, primitiveType, policy, timePage);
      if (parser.hasRemaining() || packs.isEmpty()) {
        malformed();
      }
      int valueCount = totalLogicalCount(packs, policy.getMaxLogicalPositions());
      if ((aligned && nonNullCount != valueCount)
          || (floatMetadata != null
              && floatMetadata.declaredLogicalCount >= 0
              && floatMetadata.declaredLogicalCount != valueCount)) {
        malformed();
      }

      List<PlaintextSegmentSpec> segments = new ArrayList<>();
      List<DirectoryDependency> dependencies = new ArrayList<>();
      SegmentDependency alignedDependency = null;
      if (alignedPrefix != null) {
        ByteBuffer plaintext = slice(original, alignedPrefix);
        segments.add(
            new PlaintextSegmentSpec(
                SegmentKind.ALIGNED_BITMAP,
                plaintext,
                0,
                rowCount,
                false,
                0,
                0,
                rowCount,
                nonNullCount,
                null));
        alignedDependency =
            SegmentDependency.forProducer(
                pageIdentity, SegmentKind.ALIGNED_BITMAP, segments.size() - 1, plaintext);
        dependencies.add(alignedDependency.getDirectoryRecord());
      }

      SegmentDependency packDependency = alignedDependency;
      if (encodingPrefix != null) {
        ByteBuffer plaintext = slice(original, encodingPrefix);
        segments.add(
            new PlaintextSegmentSpec(
                SegmentKind.ENCODING_PREFIX,
                plaintext,
                0,
                valueCount,
                false,
                0,
                0,
                floatMetadata.maxPointNumber,
                floatMetadata.declaredLogicalCount,
                alignedDependency));
        packDependency =
            SegmentDependency.forProducer(
                pageIdentity, SegmentKind.ENCODING_PREFIX, segments.size() - 1, plaintext);
        dependencies.add(packDependency.getDirectoryRecord());
      }

      long logicalStart = 0;
      long pageTimeMin = Long.MAX_VALUE;
      long pageTimeMax = Long.MIN_VALUE;
      int packIndex = 0;
      while (packIndex < packs.size()) {
        int groupEnd = packIndex;
        long groupBytes = 0;
        long groupPositions = 0;
        while (groupEnd < packs.size()
            && groupEnd - packIndex < policy.getNaturalUnitsPerSegment()) {
          Pack next = packs.get(groupEnd);
          long nextBytes = next.end() - next.offset;
          // Packs are indivisible: always admit the first one, even above the target.
          if (groupEnd > packIndex
              && (groupPositions + next.logicalCount > policy.getTargetLogicalPositions()
                  || (policy.getTargetSegmentBytes() > 0
                      && groupBytes + nextBytes > policy.getTargetSegmentBytes()))) {
            break;
          }
          groupBytes += nextBytes;
          groupPositions += next.logicalCount;
          groupEnd++;
        }
        Pack first = packs.get(packIndex);
        Pack last = packs.get(groupEnd - 1);
        int groupLogicalCount = 0;
        long groupTimeMin = Long.MAX_VALUE;
        long groupTimeMax = Long.MIN_VALUE;
        for (int i = packIndex; i < groupEnd; i++) {
          Pack pack = packs.get(i);
          groupLogicalCount = Math.addExact(groupLogicalCount, pack.logicalCount);
          if (timePage) {
            groupTimeMin = Math.min(groupTimeMin, pack.timeMin);
            groupTimeMax = Math.max(groupTimeMax, pack.timeMax);
          }
        }
        if (timePage) {
          pageTimeMin = Math.min(pageTimeMin, groupTimeMin);
          pageTimeMax = Math.max(pageTimeMax, groupTimeMax);
        }
        segments.add(
            new PlaintextSegmentSpec(
                SegmentKind.TS2DIFF_PACKS,
                slice(original, new Slice(first.offset, last.end() - first.offset)),
                logicalStart,
                groupLogicalCount,
                timePage,
                timePage ? groupTimeMin : 0,
                timePage ? groupTimeMax : 0,
                groupEnd - packIndex,
                0,
                packDependency));
        logicalStart = Math.addExact(logicalStart, groupLogicalCount);
        packIndex = groupEnd;
      }

      return new EncodingAnalysis(
          original,
          segments,
          dependencies,
          aligned ? rowCount : valueCount,
          timePage,
          timePage ? pageTimeMin : 0,
          timePage ? pageTimeMax : 0);
    } catch (BufferUnderflowException | ArithmeticException | IllegalArgumentException e) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT, e);
    }
  }

  @Override
  public Column toColumn(
      VerifiedCompressedSegment segment, VerifiedDependencySet verifiedDependencies)
      throws IOException {
    if (segment == null || verifiedDependencies == null) {
      malformed();
    }
    SegmentDescriptor descriptor = segment.getDescriptor();
    if (descriptor.getSegmentKind() != SegmentKind.TS2DIFF_PACKS
        || descriptor.getEncodingId() != ENCODING_ID
        || descriptor.getDataTypeId() != Byte.toUnsignedInt(dataType.getType())) {
      malformed();
    }
    verifiedDependencies.verifyRequiredDependency(descriptor);
    FloatMetadata floatMetadata = null;
    if (isFloatingPoint(dataType)) {
      ByteBuffer prefix = verifiedDependencies.require(descriptor);
      floatMetadata = readFloatMetadata(prefix, SegmentPolicy.DEFAULT_MAX_LOGICAL_POSITIONS);
      if (prefix.hasRemaining()) {
        malformed();
      }
    }

    ByteBuffer plaintext = segment.getPlaintext().order(ByteOrder.BIG_ENDIAN);
    List<Pack> packs =
        readPacks(
            plaintext, plaintext.duplicate(), primitiveType, SegmentPolicy.oneNaturalUnit(), false);
    if (plaintext.hasRemaining()
        || packs.size() != descriptor.getCodecParameter0()
        || totalLogicalCount(packs, SegmentPolicy.DEFAULT_MAX_LOGICAL_POSITIONS)
            != descriptor.getLogicalCount()) {
      malformed();
    }

    SegmentedColumnBuilder builder =
        new SegmentedColumnBuilder(null, descriptor.getLogicalCount(), dataType);
    int segmentOffset = 0;
    for (Pack pack : packs) {
      ByteBuffer encodedPack = slice(segment.getPlaintext(), new Slice(pack.offset, pack.length));
      Column primitiveColumn = decodePrimitivePack(encodedPack);
      Column decoded =
          floatMetadata == null
              ? primitiveColumn
              : convertFloatingPoint(
                  primitiveColumn,
                  floatMetadata,
                  Math.toIntExact(descriptor.getLogicalStart()) + segmentOffset);
      builder.appendSegment(decoded);
      segmentOffset = Math.addExact(segmentOffset, pack.logicalCount);
    }
    return builder.build();
  }

  /** Maps an authenticated aligned row range to the exact non-null TS_2DIFF logical range. */
  public static ValueRange alignedRowsToValues(
      ByteBuffer verifiedAlignedBitmap, int rowStartInclusive, int rowEndExclusive) {
    AlignedBitmapIndex.ValueRange range =
        AlignedBitmapIndex.parse(verifiedAlignedBitmap)
            .mapRange(rowStartInclusive, rowEndExclusive);
    return new ValueRange(range.getStart(), range.getCount());
  }

  private Column decodePrimitivePack(ByteBuffer encodedPack) {
    Column decoded;
    if (primitiveType == TSDataType.INT32) {
      TSDataType decodedType = isFloatingPoint(dataType) ? TSDataType.INT32 : dataType;
      decoded = new DeltaBinaryDecoder.IntDeltaDecoder().readColumn(encodedPack, decodedType);
    } else {
      decoded = new DeltaBinaryDecoder.LongDeltaDecoder().readColumn(encodedPack, primitiveType);
    }
    if (encodedPack.hasRemaining()) {
      malformed();
    }
    return decoded;
  }

  private Column convertFloatingPoint(
      Column primitiveColumn, FloatMetadata metadata, int absoluteStart) {
    int count = primitiveColumn.getPositionCount();
    if (metadata.declaredLogicalCount >= 0
        && Math.addExact(absoluteStart, count) > metadata.declaredLogicalCount) {
      malformed();
    }
    boolean firstUnderflow = metadata.isUnderflow(absoluteStart);
    boolean firstRaw = metadata.isRaw(absoluteStart);
    boolean uniform = true;
    for (int i = 1; i < count; i++) {
      if (metadata.isUnderflow(absoluteStart + i) != firstUnderflow
          || metadata.isRaw(absoluteStart + i) != firstRaw) {
        uniform = false;
        break;
      }
    }
    if (uniform && primitiveColumn instanceof DeltaEncodedColumn) {
      return ((DeltaEncodedColumn) primitiveColumn)
          .toFloatingPoint(dataType, firstUnderflow ? metadata.maxPointValue : 1, firstRaw);
    }
    if (dataType == TSDataType.FLOAT) {
      float[] values = new float[count];
      for (int i = 0; i < count; i++) {
        int value = primitiveColumn.getInt(i);
        values[i] =
            metadata.isRaw(absoluteStart + i)
                ? Float.intBitsToFloat(value)
                : (float)
                    (value
                        / (metadata.isUnderflow(absoluteStart + i) ? metadata.maxPointValue : 1));
      }
      return new FloatColumn(count, Optional.empty(), values);
    }
    double[] values = new double[count];
    for (int i = 0; i < count; i++) {
      long value = primitiveColumn.getLong(i);
      values[i] =
          metadata.isRaw(absoluteStart + i)
              ? Double.longBitsToDouble(value)
              : value / (metadata.isUnderflow(absoluteStart + i) ? metadata.maxPointValue : 1);
    }
    return new DoubleColumn(count, Optional.empty(), values);
  }

  private static List<Pack> readPacks(
      ByteBuffer parser,
      ByteBuffer source,
      TSDataType primitiveType,
      SegmentPolicy policy,
      boolean calculateTimeRange) {
    List<Pack> packs = new ArrayList<>();
    int primitiveBits = primitiveType == TSDataType.INT32 ? Integer.SIZE : Long.SIZE;
    int headerLength =
        primitiveType == TSDataType.INT32 ? 4 * Integer.BYTES : 2 * Integer.BYTES + 2 * Long.BYTES;
    while (parser.hasRemaining()) {
      int start = parser.position();
      requireRemaining(parser, headerLength);
      int residualCount = parser.getInt(start);
      int width = parser.getInt(start + Integer.BYTES);
      if (residualCount < 0
          || residualCount >= policy.getMaxLogicalPositions()
          || width < 0
          || width > primitiveBits) {
        malformed();
      }
      long payloadLength =
          Math.addExact(Math.multiplyExact((long) residualCount, width), Byte.SIZE - 1) / Byte.SIZE;
      long packLength = Math.addExact(headerLength, payloadLength);
      if (packLength > parser.remaining() || packLength > Integer.MAX_VALUE) {
        malformed();
      }
      int length = (int) packLength;
      int logicalCount = Math.addExact(residualCount, 1);
      long timeMin = 0;
      long timeMax = 0;
      if (calculateTimeRange) {
        ByteBuffer packBytes = slice(source, new Slice(start, length));
        Column decoded =
            new DeltaBinaryDecoder.LongDeltaDecoder().readColumn(packBytes, primitiveType);
        if (packBytes.hasRemaining() || decoded.getPositionCount() != logicalCount) {
          malformed();
        }
        timeMin = decoded.getLong(0);
        timeMax = timeMin;
        for (int i = 1; i < decoded.getPositionCount(); i++) {
          long value = decoded.getLong(i);
          timeMin = Math.min(timeMin, value);
          timeMax = Math.max(timeMax, value);
        }
      }
      packs.add(new Pack(start, length, logicalCount, timeMin, timeMax));
      parser.position(start + length);
    }
    return packs;
  }

  private static FloatMetadata readFloatMetadata(ByteBuffer input, int maxLogicalPositions) {
    int first = readCanonicalUnsignedVarInt(input);
    if (first < 0) {
      malformed();
    }
    if (first != FLOAT_OVERFLOW_WITHOUT_RAW && first != FLOAT_OVERFLOW_WITH_RAW) {
      return new FloatMetadata(first, -1, null, null);
    }
    int logicalCount = readCanonicalUnsignedVarInt(input);
    if (logicalCount < 0 || logicalCount > maxLogicalPositions) {
      malformed();
    }
    int bitmapLength = checkedBitmapLength(logicalCount, true);
    byte[] underflow = readBytes(input, bitmapLength);
    byte[] raw = first == FLOAT_OVERFLOW_WITH_RAW ? readBytes(input, bitmapLength) : null;
    int maxPointNumber = readCanonicalUnsignedVarInt(input);
    if (maxPointNumber < 0) {
      malformed();
    }
    return new FloatMetadata(maxPointNumber, logicalCount, underflow, raw);
  }

  private static int readCanonicalUnsignedVarInt(ByteBuffer input) {
    long value = 0;
    int length = 0;
    while (length < 5) {
      if (!input.hasRemaining()) {
        malformed();
      }
      int current = Byte.toUnsignedInt(input.get());
      value |= (long) (current & 0x7F) << (length * 7);
      length++;
      if ((current & 0x80) == 0) {
        if (value > 0xFFFF_FFFFL || canonicalUnsignedLength(value) != length) {
          malformed();
        }
        return (int) value;
      }
    }
    malformed();
    return 0;
  }

  private static int canonicalUnsignedLength(long value) {
    int length = 1;
    while ((value >>>= 7) != 0) {
      length++;
    }
    return length;
  }

  private static byte[] readBytes(ByteBuffer input, int length) {
    requireRemaining(input, length);
    byte[] value = new byte[length];
    input.get(value);
    return value;
  }

  private static int checkedBitmapLength(int logicalCount, boolean legacyBitMapLayout) {
    if (logicalCount < 0) {
      malformed();
    }
    long length =
        legacyBitMapLayout
            ? (long) logicalCount / Byte.SIZE + 1
            : ((long) logicalCount + Byte.SIZE - 1) / Byte.SIZE;
    if (length > Integer.MAX_VALUE) {
      malformed();
    }
    return (int) length;
  }

  private static int countAlignedValues(ByteBuffer input, int bitmapLength, int rowCount) {
    ByteBuffer bitmap = input.duplicate();
    bitmap.limit(bitmap.position() + bitmapLength);
    byte[] bytes = new byte[bitmapLength];
    bitmap.get(bytes);
    return countAlignedValues(bytes, 0, rowCount);
  }

  private static int countAlignedValues(byte[] bitmap, int start, int end) {
    int count = 0;
    for (int i = start; i < end; i++) {
      if ((Byte.toUnsignedInt(bitmap[i / Byte.SIZE]) & (ALIGNED_MASK >>> (i % Byte.SIZE))) != 0) {
        count++;
      }
    }
    return count;
  }

  private static int totalLogicalCount(List<Pack> packs, int maximum) {
    int total = 0;
    for (Pack pack : packs) {
      total = Math.addExact(total, pack.logicalCount);
      if (total > maximum) {
        malformed();
      }
    }
    return total;
  }

  private static void requireRemaining(ByteBuffer input, int length) {
    if (length < 0 || input.remaining() < length) {
      malformed();
    }
  }

  private static ByteBuffer slice(ByteBuffer source, Slice slice) {
    ByteBuffer result = source.duplicate().order(ByteOrder.BIG_ENDIAN);
    if (slice.offset < 0 || slice.length < 0 || slice.end() > result.limit()) {
      malformed();
    }
    result.position(slice.offset).limit(slice.end());
    return result.slice().order(ByteOrder.BIG_ENDIAN).asReadOnlyBuffer();
  }

  private static boolean isSupported(TSDataType type) {
    return type == TSDataType.INT32
        || type == TSDataType.DATE
        || type == TSDataType.INT64
        || type == TSDataType.TIMESTAMP
        || type == TSDataType.FLOAT
        || type == TSDataType.DOUBLE;
  }

  private static boolean isFloatingPoint(TSDataType type) {
    return type == TSDataType.FLOAT || type == TSDataType.DOUBLE;
  }

  private static TSDataType primitiveType(TSDataType type) {
    if (type == TSDataType.FLOAT || type == TSDataType.INT32 || type == TSDataType.DATE) {
      return TSDataType.INT32;
    }
    return type == TSDataType.TIMESTAMP ? TSDataType.TIMESTAMP : TSDataType.INT64;
  }

  private static void malformed() {
    throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
  }

  /** Exact logical value cover corresponding to an aligned row range. */
  public static final class ValueRange {
    private final int start;
    private final int count;

    private ValueRange(int start, int count) {
      this.start = start;
      this.count = count;
    }

    public int getStart() {
      return start;
    }

    public int getCount() {
      return count;
    }
  }

  private static final class Slice {
    private final int offset;
    private final int length;

    private Slice(int offset, int length) {
      this.offset = offset;
      this.length = length;
    }

    private int end() {
      return Math.addExact(offset, length);
    }
  }

  private static final class Pack {
    private final int offset;
    private final int length;
    private final int logicalCount;
    private final long timeMin;
    private final long timeMax;

    private Pack(int offset, int length, int logicalCount, long timeMin, long timeMax) {
      this.offset = offset;
      this.length = length;
      this.logicalCount = logicalCount;
      this.timeMin = timeMin;
      this.timeMax = timeMax;
    }

    private int end() {
      return Math.addExact(offset, length);
    }
  }

  private static final class FloatMetadata {
    private final int maxPointNumber;
    private final double maxPointValue;
    private final int declaredLogicalCount;
    private final byte[] underflow;
    private final byte[] raw;

    private FloatMetadata(
        int maxPointNumber, int declaredLogicalCount, byte[] underflow, byte[] raw) {
      this.maxPointNumber = maxPointNumber;
      this.maxPointValue = maxPointNumber <= 0 ? 1 : Math.pow(10, maxPointNumber);
      this.declaredLogicalCount = declaredLogicalCount;
      this.underflow = underflow;
      this.raw = raw;
    }

    private boolean isUnderflow(int position) {
      return underflow == null || isMarked(underflow, position);
    }

    private boolean isRaw(int position) {
      return raw != null && isMarked(raw, position);
    }

    private static boolean isMarked(byte[] bitmap, int position) {
      return position >= 0
          && position / Byte.SIZE < bitmap.length
          && (Byte.toUnsignedInt(bitmap[position / Byte.SIZE]) & (1 << (position % Byte.SIZE)))
              != 0;
    }
  }
}
