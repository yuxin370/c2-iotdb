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
import org.apache.tsfile.encoding.decoder.IntRleDecoder;
import org.apache.tsfile.encoding.decoder.LongRleDecoder;
import org.apache.tsfile.encoding.decoder.RleDecoder;
import org.apache.tsfile.encrypt.segment.DirectoryDependency;
import org.apache.tsfile.encrypt.segment.PageIdentity;
import org.apache.tsfile.encrypt.segment.SecureFormatError;
import org.apache.tsfile.encrypt.segment.SecureFormatException;
import org.apache.tsfile.encrypt.segment.SegmentDescriptor;
import org.apache.tsfile.encrypt.segment.SegmentKind;
import org.apache.tsfile.encrypt.segment.VerifiedCompressedSegment;
import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.file.metadata.enums.TSEncoding;
import org.apache.tsfile.read.common.block.column.DoubleColumn;
import org.apache.tsfile.read.common.block.column.FloatColumn;
import org.apache.tsfile.read.common.block.column.RunLengthEncodedColumn;
import org.apache.tsfile.read.common.block.column.SegmentedColumnBuilder;
import org.apache.tsfile.utils.ReadWriteForEncodingUtils;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.BufferUnderflowException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/** Production CCDB-AS-1.0 adapter for complete hybrid RLE/bit-packed runs. */
public final class RleSegmentAdapter implements EncodingSegmentAdapter {

  private static final int ALIGNED_MASK = 0x80;
  private static final int FLOAT_OVERFLOW_WITHOUT_RAW = Integer.MAX_VALUE;
  private static final int FLOAT_OVERFLOW_WITH_RAW = Integer.MAX_VALUE - 1;
  private static final int ENCODING_ID = Byte.toUnsignedInt(TSEncoding.RLE.serialize());

  private final TSDataType dataType;
  private final boolean aligned;
  private final boolean timePage;
  private final TSDataType primitiveType;

  public RleSegmentAdapter(TSDataType dataType, boolean aligned, boolean timePage) {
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

      int encodingPrefixStart = parser.position();
      FloatMetadata floatMetadata = null;
      if (isFloatingPoint(dataType)) {
        floatMetadata = readFloatMetadata(parser, policy.getMaxLogicalPositions());
      }
      int packageLengthOffset = parser.position();
      int packageLength = readCanonicalUnsignedVarInt(parser);
      if (packageLength < 1 || packageLength != parser.remaining()) {
        malformed();
      }
      int bitWidth = Byte.toUnsignedInt(parser.get());
      if (bitWidth > primitiveBitWidth()) {
        malformed();
      }
      Slice encodingPrefix =
          new Slice(encodingPrefixStart, parser.position() - encodingPrefixStart);

      List<Run> runs = readRuns(parser, bitWidth, policy, timePage);
      if (parser.hasRemaining() || runs.isEmpty()) {
        malformed();
      }
      int valueCount = totalLogicalCount(runs, policy.getMaxLogicalPositions());
      if ((aligned && valueCount != nonNullCount)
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

      Map<Run, List<EncodedRunPart>> splitRuns = new HashMap<>();
      int reframedPackageLength = packageLength;
      for (Run run : runs) {
        if (run.logicalCount > policy.getTargetLogicalPositions()) {
          List<EncodedRunPart> parts =
              splitRun(original, run, bitWidth, policy.getTargetLogicalPositions(), timePage);
          splitRuns.put(run, parts);
          reframedPackageLength -= run.length;
          for (EncodedRunPart part : parts) {
            reframedPackageLength =
                Math.addExact(reframedPackageLength, part.plaintext.remaining());
          }
        }
      }
      ByteBuffer prefixPlaintext = slice(original, encodingPrefix);
      if (!splitRuns.isEmpty()) {
        int metadataLength = packageLengthOffset - encodingPrefixStart;
        prefixPlaintext =
            ByteBuffer.allocate(
                metadataLength + canonicalUnsignedLength(reframedPackageLength) + 1);
        prefixPlaintext.put(slice(original, new Slice(encodingPrefixStart, metadataLength)));
        ReadWriteForEncodingUtils.writeUnsignedVarInt(reframedPackageLength, prefixPlaintext);
        prefixPlaintext.put((byte) bitWidth).flip();
      }
      segments.add(
          new PlaintextSegmentSpec(
              SegmentKind.ENCODING_PREFIX,
              prefixPlaintext,
              0,
              valueCount,
              false,
              0,
              0,
              bitWidth,
              reframedPackageLength,
              alignedDependency));
      SegmentDependency runDependency =
          SegmentDependency.forProducer(
              pageIdentity, SegmentKind.ENCODING_PREFIX, segments.size() - 1, prefixPlaintext);
      dependencies.add(runDependency.getDirectoryRecord());

      long logicalStart = 0;
      long pageTimeMin = Long.MAX_VALUE;
      long pageTimeMax = Long.MIN_VALUE;
      int runIndex = 0;
      boolean reframed = false;
      while (runIndex < runs.size()) {
        Run first = runs.get(runIndex);
        if (first.logicalCount > policy.getTargetLogicalPositions()) {
          reframed = true;
          for (EncodedRunPart part : splitRuns.get(first)) {
            if (timePage) {
              pageTimeMin = Math.min(pageTimeMin, part.timeMin);
              pageTimeMax = Math.max(pageTimeMax, part.timeMax);
            }
            segments.add(
                new PlaintextSegmentSpec(
                    SegmentKind.RLE_RUNS,
                    part.plaintext,
                    logicalStart,
                    part.logicalCount,
                    timePage,
                    timePage ? part.timeMin : 0,
                    timePage ? part.timeMax : 0,
                    bitWidth,
                    0,
                    runDependency));
            logicalStart = Math.addExact(logicalStart, part.logicalCount);
          }
          runIndex++;
          continue;
        }
        int groupEnd = groupEnd(runs, runIndex, policy);
        Run last = runs.get(groupEnd - 1);
        int logicalCount = 0;
        long timeMin = Long.MAX_VALUE;
        long timeMax = Long.MIN_VALUE;
        for (int i = runIndex; i < groupEnd; i++) {
          Run run = runs.get(i);
          logicalCount = Math.addExact(logicalCount, run.logicalCount);
          if (timePage) {
            timeMin = Math.min(timeMin, run.timeMin);
            timeMax = Math.max(timeMax, run.timeMax);
          }
        }
        if (timePage) {
          pageTimeMin = Math.min(pageTimeMin, timeMin);
          pageTimeMax = Math.max(pageTimeMax, timeMax);
        }
        segments.add(
            new PlaintextSegmentSpec(
                SegmentKind.RLE_RUNS,
                slice(original, new Slice(first.offset, last.end() - first.offset)),
                logicalStart,
                logicalCount,
                timePage,
                timePage ? timeMin : 0,
                timePage ? timeMax : 0,
                bitWidth,
                0,
                runDependency));
        logicalStart = Math.addExact(logicalStart, logicalCount);
        runIndex = groupEnd;
      }

      return reframed
          ? EncodingAnalysis.losslesslyReframed(
              original,
              segments,
              dependencies,
              aligned ? rowCount : valueCount,
              timePage,
              timePage ? pageTimeMin : 0,
              timePage ? pageTimeMax : 0)
          : new EncodingAnalysis(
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
    if (descriptor.getSegmentKind() != SegmentKind.RLE_RUNS
        || descriptor.getEncodingId() != ENCODING_ID
        || descriptor.getDataTypeId() != Byte.toUnsignedInt(dataType.getType())) {
      malformed();
    }
    verifiedDependencies.verifyRequiredDependency(descriptor);
    Prefix prefix = parseVerifiedPrefix(verifiedDependencies.require(descriptor));
    if (descriptor.getCodecParameter0() != prefix.bitWidth
        || descriptor.getCodecParameter1() != 0) {
      malformed();
    }

    ByteBuffer plaintext = segment.getPlaintext().order(ByteOrder.BIG_ENDIAN);
    List<Run> runs = readRuns(plaintext, prefix.bitWidth, SegmentPolicy.oneNaturalUnit(), false);
    if (plaintext.hasRemaining()
        || totalLogicalCount(runs, SegmentPolicy.DEFAULT_MAX_LOGICAL_POSITIONS)
            != descriptor.getLogicalCount()) {
      malformed();
    }

    SegmentedColumnBuilder builder =
        new SegmentedColumnBuilder(null, descriptor.getLogicalCount(), dataType);
    // Keep the existing decoder's run state for the entire verified segment instead of copying
    // and reparsing a synthetic RLE package for every run.
    ByteBuffer input = frameRuns(segment.getPlaintext(), prefix.bitWidth);
    RleDecoder decoder =
        primitiveType == TSDataType.INT32 ? new IntRleDecoder() : new LongRleDecoder();
    TSDataType decodedType = isFloatingPoint(dataType) ? primitiveType : dataType;
    int segmentOffset = 0;
    for (Run run : runs) {
      Column primitiveColumn;
      try {
        primitiveColumn = decoder.readColumn(input, decodedType);
      } catch (IOException | RuntimeException e) {
        throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT, e);
      }
      Column decoded =
          prefix.floatMetadata == null
              ? primitiveColumn
              : convertFloatingPoint(
                  primitiveColumn,
                  prefix.floatMetadata,
                  Math.toIntExact(descriptor.getLogicalStart()) + segmentOffset);
      builder.appendSegment(decoded);
      segmentOffset = Math.addExact(segmentOffset, run.logicalCount);
    }
    if (decoder.hasNext(input)) {
      malformed();
    }
    return builder.build();
  }

  /** Maps an authenticated aligned row range to the exact non-null RLE logical range. */
  public static ValueRange alignedRowsToValues(
      ByteBuffer verifiedAlignedBitmap, int rowStartInclusive, int rowEndExclusive) {
    AlignedBitmapIndex.ValueRange range =
        AlignedBitmapIndex.parse(verifiedAlignedBitmap)
            .mapRange(rowStartInclusive, rowEndExclusive);
    return new ValueRange(range.getStart(), range.getCount());
  }

  private Prefix parseVerifiedPrefix(ByteBuffer verifiedPrefix) {
    ByteBuffer input = verifiedPrefix.slice().order(ByteOrder.BIG_ENDIAN);
    FloatMetadata metadata = null;
    if (isFloatingPoint(dataType)) {
      metadata = readFloatMetadata(input, SegmentPolicy.DEFAULT_MAX_LOGICAL_POSITIONS);
    }
    int packageLength = readCanonicalUnsignedVarInt(input);
    if (packageLength < 1 || !input.hasRemaining()) {
      malformed();
    }
    int bitWidth = Byte.toUnsignedInt(input.get());
    if (bitWidth > primitiveBitWidth() || input.hasRemaining()) {
      malformed();
    }
    return new Prefix(bitWidth, packageLength, metadata);
  }

  private List<Run> readRuns(
      ByteBuffer parser, int bitWidth, SegmentPolicy policy, boolean calculateTimeRange) {
    List<Run> runs = new ArrayList<>();
    while (parser.hasRemaining()) {
      int start = parser.position();
      int header = readCanonicalUnsignedVarInt(parser);
      if (header <= 0) {
        malformed();
      }
      boolean bitPacked = (header & 1) != 0;
      int logicalCount;
      if (bitPacked) {
        int groupCount = header >>> 1;
        if (groupCount <= 0 || groupCount > TSFileConfig.RLE_MAX_BIT_PACKED_NUM) {
          malformed();
        }
        requireRemaining(parser, 1);
        int lastBitPackedCount = Byte.toUnsignedInt(parser.get());
        if (lastBitPackedCount <= 0 || lastBitPackedCount > TSFileConfig.RLE_MIN_REPEATED_NUM) {
          malformed();
        }
        logicalCount =
            Math.addExact(
                Math.multiplyExact(groupCount - 1, TSFileConfig.RLE_MIN_REPEATED_NUM),
                lastBitPackedCount);
        int payloadLength = Math.multiplyExact(groupCount, bitWidth);
        requireRemaining(parser, payloadLength);
        parser.position(parser.position() + payloadLength);
      } else {
        logicalCount = header >>> 1;
        if (logicalCount <= 0 || logicalCount > TSFileConfig.RLE_MAX_REPEATED_NUM) {
          malformed();
        }
        int repeatedValueBytes = (bitWidth + Byte.SIZE - 1) / Byte.SIZE;
        requireRemaining(parser, repeatedValueBytes);
        parser.position(parser.position() + repeatedValueBytes);
      }
      if (logicalCount > policy.getMaxLogicalPositions()) {
        malformed();
      }
      int length = parser.position() - start;
      long timeMin = 0;
      long timeMax = 0;
      if (calculateTimeRange) {
        ByteBuffer encodedRun = slice(parser, new Slice(start, length));
        Column decoded = decodePrimitiveRun(encodedRun, bitWidth);
        if (decoded.getPositionCount() != logicalCount) {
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
      runs.add(new Run(start, length, logicalCount, bitPacked, timeMin, timeMax));
    }
    return runs;
  }

  private Column decodePrimitiveRun(ByteBuffer encodedRun, int bitWidth) {
    ByteBuffer input = frameRuns(encodedRun, bitWidth);
    try {
      Column decoded;
      if (primitiveType == TSDataType.INT32) {
        TSDataType decodedType = isFloatingPoint(dataType) ? TSDataType.INT32 : dataType;
        decoded = new IntRleDecoder().readColumn(input, decodedType);
      } else {
        decoded = new LongRleDecoder().readColumn(input, primitiveType);
      }
      if (input.hasRemaining()) {
        malformed();
      }
      return decoded;
    } catch (IOException | RuntimeException e) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT, e);
    }
  }

  private static ByteBuffer frameRuns(ByteBuffer encodedRuns, int bitWidth) {
    int length = Math.addExact(encodedRuns.remaining(), 1);
    ByteBuffer input = ByteBuffer.allocate(Math.addExact(canonicalUnsignedLength(length), length));
    ReadWriteForEncodingUtils.writeUnsignedVarInt(length, input);
    input.put((byte) bitWidth).put(encodedRuns);
    input.flip();
    return input;
  }

  private Column convertFloatingPoint(
      Column primitiveColumn, FloatMetadata metadata, int absoluteStart) {
    int count = primitiveColumn.getPositionCount();
    if (metadata.declaredLogicalCount >= 0
        && Math.addExact(absoluteStart, count) > metadata.declaredLogicalCount) {
      malformed();
    }
    if (primitiveColumn instanceof RunLengthEncodedColumn) {
      return convertRepeatedFloatingPoint(primitiveColumn, metadata, absoluteStart);
    }
    if (dataType == TSDataType.FLOAT) {
      float[] values = new float[count];
      for (int i = 0; i < count; i++) {
        values[i] = decodeFloat(primitiveColumn.getInt(i), metadata, absoluteStart + i);
      }
      return new FloatColumn(count, Optional.empty(), values);
    }
    double[] values = new double[count];
    for (int i = 0; i < count; i++) {
      values[i] = decodeDouble(primitiveColumn.getLong(i), metadata, absoluteStart + i);
    }
    return new DoubleColumn(count, Optional.empty(), values);
  }

  private Column convertRepeatedFloatingPoint(
      Column primitiveColumn, FloatMetadata metadata, int absoluteStart) {
    int count = primitiveColumn.getPositionCount();
    if (metadata.declaredLogicalCount < 0) {
      // Without overflow bitmaps, every value in this run uses the same scale.
      return new RunLengthEncodedColumn(
          floatingPointValue(primitiveColumn, metadata, absoluteStart), count);
    }
    SegmentedColumnBuilder builder = new SegmentedColumnBuilder(null, count, dataType);
    int runStart = 0;
    boolean previousScaled = metadata.isScaled(absoluteStart);
    boolean previousRaw = metadata.isRaw(absoluteStart);
    for (int i = 1; i < count; i++) {
      boolean scaled = metadata.isScaled(absoluteStart + i);
      boolean raw = metadata.isRaw(absoluteStart + i);
      if (scaled != previousScaled || raw != previousRaw) {
        builder.appendRepeatedValue(
            floatingPointValue(primitiveColumn, metadata, absoluteStart + runStart), i - runStart);
        runStart = i;
        previousScaled = scaled;
        previousRaw = raw;
      }
    }
    builder.appendRepeatedValue(
        floatingPointValue(primitiveColumn, metadata, absoluteStart + runStart), count - runStart);
    return builder.build();
  }

  private Column floatingPointValue(
      Column primitiveColumn, FloatMetadata metadata, int absolutePosition) {
    if (dataType == TSDataType.FLOAT) {
      return new FloatColumn(
          1,
          Optional.empty(),
          new float[] {decodeFloat(primitiveColumn.getInt(0), metadata, absolutePosition)});
    }
    return new DoubleColumn(
        1,
        Optional.empty(),
        new double[] {decodeDouble(primitiveColumn.getLong(0), metadata, absolutePosition)});
  }

  private static float decodeFloat(int value, FloatMetadata metadata, int position) {
    return metadata.isRaw(position)
        ? Float.intBitsToFloat(value)
        : (float) (value / (metadata.isScaled(position) ? metadata.maxPointValue : 1));
  }

  private static double decodeDouble(long value, FloatMetadata metadata, int position) {
    return metadata.isRaw(position)
        ? Double.longBitsToDouble(value)
        : value / (metadata.isScaled(position) ? metadata.maxPointValue : 1);
  }

  private static int groupEnd(List<Run> runs, int start, SegmentPolicy policy) {
    int end = start;
    int bytes = 0;
    int positions = 0;
    int targetBytes = policy.getTargetSegmentBytes();
    int targetPositions = policy.getTargetLogicalPositions();
    while (end < runs.size() && end - start < policy.getNaturalUnitsPerSegment()) {
      Run next = runs.get(end);
      int nextBytes = next.length;
      if (end > start && targetBytes > 0 && Math.addExact(bytes, nextBytes) > targetBytes) {
        break;
      }
      if (end > start && Math.addExact(positions, next.logicalCount) > targetPositions) {
        break;
      }
      bytes = Math.addExact(bytes, nextBytes);
      positions = Math.addExact(positions, next.logicalCount);
      end++;
      if ((targetBytes > 0 && bytes >= targetBytes) || positions >= targetPositions) {
        break;
      }
    }
    return end;
  }

  private List<EncodedRunPart> splitRun(
      ByteBuffer original,
      Run run,
      int bitWidth,
      int targetLogicalPositions,
      boolean calculateTimeRange) {
    ByteBuffer encoded = slice(original, new Slice(run.offset, run.length));
    ByteBuffer parser = encoded.duplicate();
    int header = readCanonicalUnsignedVarInt(parser);
    List<EncodedRunPart> parts = new ArrayList<>();
    if (!run.bitPacked) {
      byte[] repeatedValue = readBytes(parser, parser.remaining());
      int remaining = run.logicalCount;
      while (remaining > 0) {
        int logicalCount = Math.min(remaining, targetLogicalPositions);
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        ReadWriteForEncodingUtils.writeUnsignedVarInt(logicalCount << 1, output);
        output.write(repeatedValue, 0, repeatedValue.length);
        parts.add(runPart(output.toByteArray(), bitWidth, logicalCount, calculateTimeRange));
        remaining -= logicalCount;
      }
      return parts;
    }

    int groupCount = header >>> 1;
    int finalGroupCount = Byte.toUnsignedInt(parser.get());
    byte[] payload = readBytes(parser, parser.remaining());
    int groupsPerPart =
        Math.max(
            1,
            Math.min(
                groupCount,
                (targetLogicalPositions + TSFileConfig.RLE_MIN_REPEATED_NUM - 1)
                    / TSFileConfig.RLE_MIN_REPEATED_NUM));
    int groupStart = 0;
    while (groupStart < groupCount) {
      int partGroups = Math.min(groupsPerPart, groupCount - groupStart);
      boolean finalPart = groupStart + partGroups == groupCount;
      int lastCount = finalPart ? finalGroupCount : TSFileConfig.RLE_MIN_REPEATED_NUM;
      int logicalCount =
          Math.addExact(
              Math.multiplyExact(partGroups - 1, TSFileConfig.RLE_MIN_REPEATED_NUM), lastCount);
      ByteArrayOutputStream output = new ByteArrayOutputStream();
      ReadWriteForEncodingUtils.writeUnsignedVarInt((partGroups << 1) | 1, output);
      output.write(lastCount);
      int payloadOffset = Math.multiplyExact(groupStart, bitWidth);
      int payloadLength = Math.multiplyExact(partGroups, bitWidth);
      output.write(payload, payloadOffset, payloadLength);
      parts.add(runPart(output.toByteArray(), bitWidth, logicalCount, calculateTimeRange));
      groupStart += partGroups;
    }
    return parts;
  }

  private EncodedRunPart runPart(
      byte[] encoded, int bitWidth, int logicalCount, boolean calculateTimeRange) {
    long timeMin = 0;
    long timeMax = 0;
    if (calculateTimeRange) {
      Column decoded = decodePrimitiveRun(ByteBuffer.wrap(encoded), bitWidth);
      if (decoded.getPositionCount() != logicalCount) {
        malformed();
      }
      timeMin = decoded.getLong(0);
      timeMax = timeMin;
      for (int position = 1; position < decoded.getPositionCount(); position++) {
        long value = decoded.getLong(position);
        timeMin = Math.min(timeMin, value);
        timeMax = Math.max(timeMax, value);
      }
    }
    return new EncodedRunPart(
        ByteBuffer.wrap(encoded).asReadOnlyBuffer(), logicalCount, timeMin, timeMax);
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
    byte[] scaled = readBytes(input, bitmapLength);
    byte[] raw = first == FLOAT_OVERFLOW_WITH_RAW ? readBytes(input, bitmapLength) : null;
    int maxPointNumber = readCanonicalUnsignedVarInt(input);
    if (maxPointNumber < 0) {
      malformed();
    }
    return new FloatMetadata(maxPointNumber, logicalCount, scaled, raw);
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

  private static int totalLogicalCount(List<Run> runs, int maximum) {
    int total = 0;
    for (Run run : runs) {
      total = Math.addExact(total, run.logicalCount);
      if (total > maximum) {
        malformed();
      }
    }
    return total;
  }

  private int primitiveBitWidth() {
    return primitiveType == TSDataType.INT32 ? Integer.SIZE : Long.SIZE;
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
    return type == TSDataType.BOOLEAN
        || type == TSDataType.INT32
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
    if (type == TSDataType.BOOLEAN
        || type == TSDataType.FLOAT
        || type == TSDataType.INT32
        || type == TSDataType.DATE) {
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

  private static final class Prefix {
    private final int bitWidth;

    @SuppressWarnings("unused")
    private final int packageLength;

    private final FloatMetadata floatMetadata;

    private Prefix(int bitWidth, int packageLength, FloatMetadata floatMetadata) {
      this.bitWidth = bitWidth;
      this.packageLength = packageLength;
      this.floatMetadata = floatMetadata;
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

  private static final class Run {
    private final int offset;
    private final int length;
    private final int logicalCount;

    private final boolean bitPacked;

    private final long timeMin;
    private final long timeMax;

    private Run(
        int offset, int length, int logicalCount, boolean bitPacked, long timeMin, long timeMax) {
      this.offset = offset;
      this.length = length;
      this.logicalCount = logicalCount;
      this.bitPacked = bitPacked;
      this.timeMin = timeMin;
      this.timeMax = timeMax;
    }

    private int end() {
      return Math.addExact(offset, length);
    }
  }

  private static final class EncodedRunPart {
    private final ByteBuffer plaintext;
    private final int logicalCount;
    private final long timeMin;
    private final long timeMax;

    private EncodedRunPart(ByteBuffer plaintext, int logicalCount, long timeMin, long timeMax) {
      this.plaintext = plaintext;
      this.logicalCount = logicalCount;
      this.timeMin = timeMin;
      this.timeMax = timeMax;
    }
  }

  private static final class FloatMetadata {
    private final double maxPointValue;
    private final int declaredLogicalCount;
    private final byte[] scaled;
    private final byte[] raw;

    private FloatMetadata(int maxPointNumber, int declaredLogicalCount, byte[] scaled, byte[] raw) {
      this.maxPointValue = maxPointNumber <= 0 ? 1 : Math.pow(10, maxPointNumber);
      this.declaredLogicalCount = declaredLogicalCount;
      this.scaled = scaled;
      this.raw = raw;
    }

    private boolean isScaled(int position) {
      return scaled == null || isMarked(scaled, position);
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
