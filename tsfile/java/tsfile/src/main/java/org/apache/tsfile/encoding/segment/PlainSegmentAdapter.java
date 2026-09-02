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
import org.apache.tsfile.block.column.ColumnBuilder;
import org.apache.tsfile.encoding.decoder.PlainDecoder;
import org.apache.tsfile.encrypt.segment.DirectoryDependency;
import org.apache.tsfile.encrypt.segment.PageIdentity;
import org.apache.tsfile.encrypt.segment.SecureFormatError;
import org.apache.tsfile.encrypt.segment.SecureFormatException;
import org.apache.tsfile.encrypt.segment.SegmentDescriptor;
import org.apache.tsfile.encrypt.segment.SegmentKind;
import org.apache.tsfile.encrypt.segment.VerifiedCompressedSegment;
import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.file.metadata.enums.TSEncoding;
import org.apache.tsfile.read.common.type.Type;
import org.apache.tsfile.read.common.type.TypeFactory;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.List;

/** Authenticated segmentation at canonical PLAIN value boundaries. */
public final class PlainSegmentAdapter implements EncodingSegmentAdapter {

  private static final int ENCODING_ID = Byte.toUnsignedInt(TSEncoding.PLAIN.serialize());

  private final TSDataType dataType;
  private final boolean aligned;
  private final boolean timePage;

  public PlainSegmentAdapter(TSDataType dataType, boolean aligned, boolean timePage) {
    if (!isSupported(dataType)
        || (timePage && aligned)
        || (timePage && dataType != TSDataType.INT64 && dataType != TSDataType.TIMESTAMP)) {
      malformed();
    }
    this.dataType = dataType;
    this.aligned = aligned;
    this.timePage = timePage;
  }

  public static boolean isSupported(TSDataType dataType) {
    return dataType == TSDataType.BOOLEAN
        || dataType == TSDataType.INT32
        || dataType == TSDataType.DATE
        || dataType == TSDataType.INT64
        || dataType == TSDataType.TIMESTAMP
        || dataType == TSDataType.FLOAT
        || dataType == TSDataType.DOUBLE
        || dataType == TSDataType.TEXT
        || dataType == TSDataType.STRING
        || dataType == TSDataType.BLOB;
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
      List<PlaintextSegmentSpec> segments = new ArrayList<>();
      List<DirectoryDependency> dependencies = new ArrayList<>();
      SegmentDependency alignedDependency = null;
      int rowCount = -1;
      int expectedValueCount = -1;
      if (aligned) {
        int prefixStart = parser.position();
        rowCount = parser.getInt();
        if (rowCount < 0 || rowCount > policy.getMaxLogicalPositions()) {
          malformed();
        }
        int bitmapLength = Math.addExact(rowCount, Byte.SIZE - 1) / Byte.SIZE;
        requireRemaining(parser, bitmapLength);
        parser.position(parser.position() + bitmapLength);
        ByteBuffer bitmap = slice(original, prefixStart, parser.position() - prefixStart);
        AlignedBitmapIndex index = AlignedBitmapIndex.parse(bitmap);
        expectedValueCount = index.getNonNullCount();
        segments.add(
            new PlaintextSegmentSpec(
                SegmentKind.ALIGNED_BITMAP,
                bitmap,
                0,
                rowCount,
                false,
                0,
                0,
                rowCount,
                expectedValueCount,
                null));
        alignedDependency =
            SegmentDependency.forProducer(
                pageIdentity, SegmentKind.ALIGNED_BITMAP, segments.size() - 1, bitmap);
        dependencies.add(alignedDependency.getDirectoryRecord());
      }

      List<ValueUnit> units = new ArrayList<>();
      while (parser.hasRemaining()) {
        if (units.size() >= policy.getMaxLogicalPositions()) {
          malformed();
        }
        int start = parser.position();
        long time = scanOne(parser);
        units.add(new ValueUnit(start, parser.position() - start, time));
      }
      if ((aligned && units.size() != expectedValueCount) || (!aligned && units.isEmpty())) {
        malformed();
      }

      long pageTimeMin = Long.MAX_VALUE;
      long pageTimeMax = Long.MIN_VALUE;
      int unitIndex = 0;
      while (unitIndex < units.size()) {
        int groupEnd = groupEnd(units, unitIndex, policy);
        ValueUnit first = units.get(unitIndex);
        ValueUnit last = units.get(groupEnd - 1);
        long timeMin = Long.MAX_VALUE;
        long timeMax = Long.MIN_VALUE;
        if (timePage) {
          for (int index = unitIndex; index < groupEnd; index++) {
            timeMin = Math.min(timeMin, units.get(index).time);
            timeMax = Math.max(timeMax, units.get(index).time);
          }
          pageTimeMin = Math.min(pageTimeMin, timeMin);
          pageTimeMax = Math.max(pageTimeMax, timeMax);
        }
        segments.add(
            new PlaintextSegmentSpec(
                SegmentKind.PLAIN_VALUES,
                slice(original, first.offset, last.end() - first.offset),
                unitIndex,
                groupEnd - unitIndex,
                timePage,
                timePage ? timeMin : 0,
                timePage ? timeMax : 0,
                0,
                0,
                alignedDependency));
        unitIndex = groupEnd;
      }

      return new EncodingAnalysis(
          original,
          segments,
          dependencies,
          aligned ? rowCount : units.size(),
          timePage,
          timePage ? pageTimeMin : 0,
          timePage ? pageTimeMax : 0);
    } catch (SecureFormatException e) {
      throw e;
    } catch (RuntimeException e) {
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
    if (descriptor.getSegmentKind() != SegmentKind.PLAIN_VALUES
        || descriptor.getEncodingId() != ENCODING_ID
        || descriptor.getDataTypeId() != Byte.toUnsignedInt(dataType.getType())
        || descriptor.getCodecParameter0() != 0
        || descriptor.getCodecParameter1() != 0) {
      malformed();
    }
    verifiedDependencies.verifyRequiredDependency(descriptor);

    try {
      ByteBuffer input = segment.getPlaintext().order(ByteOrder.BIG_ENDIAN);
      PlainDecoder decoder = new PlainDecoder();
      Type type = TypeFactory.getType(dataType);
      ColumnBuilder builder = type.createColumnBuilder(descriptor.getLogicalCount());
      for (int index = 0; index < descriptor.getLogicalCount(); index++) {
        switch (dataType) {
          case BOOLEAN:
            type.writeBoolean(builder, decoder.readBoolean(input));
            break;
          case INT32:
          case DATE:
            type.writeInt(builder, decoder.readInt(input));
            break;
          case INT64:
          case TIMESTAMP:
            type.writeLong(builder, decoder.readLong(input));
            break;
          case FLOAT:
            type.writeFloat(builder, decoder.readFloat(input));
            break;
          case DOUBLE:
            type.writeDouble(builder, decoder.readDouble(input));
            break;
          case TEXT:
          case STRING:
          case BLOB:
            type.writeBinary(builder, decoder.readBinary(input));
            break;
          default:
            malformed();
        }
      }
      if (input.hasRemaining()) {
        malformed();
      }
      return builder.build();
    } catch (SecureFormatException e) {
      throw e;
    } catch (RuntimeException e) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT, e);
    }
  }

  private long scanOne(ByteBuffer input) {
    switch (dataType) {
      case BOOLEAN:
        int value = Byte.toUnsignedInt(input.get());
        if (value > 1) {
          malformed();
        }
        return 0;
      case INT32:
      case DATE:
        readCanonicalSignedVarInt(input);
        return 0;
      case INT64:
      case TIMESTAMP:
        return input.getLong();
      case FLOAT:
        input.getFloat();
        return 0;
      case DOUBLE:
        input.getDouble();
        return 0;
      case TEXT:
      case STRING:
      case BLOB:
        int length = readCanonicalSignedVarInt(input);
        if (length < 0) {
          malformed();
        }
        requireRemaining(input, length);
        input.position(input.position() + length);
        return 0;
      default:
        malformed();
        return 0;
    }
  }

  private static int groupEnd(List<ValueUnit> units, int start, SegmentPolicy policy) {
    int end = start;
    int bytes = 0;
    int targetBytes = policy.getTargetSegmentBytes();
    while (end < units.size() && end - start < policy.getNaturalUnitsPerSegment()) {
      int nextBytes = units.get(end).length;
      if (end > start && targetBytes > 0 && Math.addExact(bytes, nextBytes) > targetBytes) {
        break;
      }
      bytes = Math.addExact(bytes, nextBytes);
      end++;
      if (targetBytes > 0 && bytes >= targetBytes) {
        break;
      }
    }
    return end;
  }

  private static int readCanonicalSignedVarInt(ByteBuffer input) {
    long encoded = 0;
    int length = 0;
    int current;
    do {
      if (!input.hasRemaining() || length == 5) {
        malformed();
      }
      current = Byte.toUnsignedInt(input.get());
      encoded |= (long) (current & 0x7F) << (length * 7);
      length++;
    } while ((current & 0x80) != 0);
    if (encoded > 0xFFFF_FFFFL || unsignedVarIntLength(encoded) != length) {
      malformed();
    }
    int zigzag = (int) encoded;
    return (zigzag >>> 1) ^ -(zigzag & 1);
  }

  private static int unsignedVarIntLength(long value) {
    int length = 1;
    while ((value & ~0x7FL) != 0) {
      value >>>= 7;
      length++;
    }
    return length;
  }

  private static ByteBuffer slice(ByteBuffer source, int offset, int length) {
    ByteBuffer slice = source.duplicate().order(ByteOrder.BIG_ENDIAN);
    slice.position(offset);
    slice.limit(Math.addExact(offset, length));
    return slice.slice().order(ByteOrder.BIG_ENDIAN);
  }

  private static void requireRemaining(ByteBuffer input, int length) {
    if (length < 0 || input.remaining() < length) {
      malformed();
    }
  }

  private static void malformed() {
    throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
  }

  private static final class ValueUnit {
    private final int offset;
    private final int length;
    private final long time;

    private ValueUnit(int offset, int length, long time) {
      this.offset = offset;
      this.length = length;
      this.time = time;
    }

    private int end() {
      return Math.addExact(offset, length);
    }
  }
}
