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
import org.apache.tsfile.encoding.decoder.IntRleDecoder;
import org.apache.tsfile.encrypt.segment.DirectoryDependency;
import org.apache.tsfile.encrypt.segment.PageIdentity;
import org.apache.tsfile.encrypt.segment.SecureFormatError;
import org.apache.tsfile.encrypt.segment.SecureFormatException;
import org.apache.tsfile.encrypt.segment.SegmentDescriptor;
import org.apache.tsfile.encrypt.segment.SegmentKind;
import org.apache.tsfile.encrypt.segment.VerifiedCompressedSegment;
import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.file.metadata.enums.TSEncoding;
import org.apache.tsfile.read.common.block.column.BinaryColumn;
import org.apache.tsfile.read.common.block.column.DictionaryColumn;
import org.apache.tsfile.read.common.block.column.IntColumn;
import org.apache.tsfile.read.common.block.column.RunLengthEncodedColumn;
import org.apache.tsfile.read.common.block.column.SegmentedColumnBuilder;
import org.apache.tsfile.utils.Binary;
import org.apache.tsfile.utils.ReadWriteForEncodingUtils;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.BufferUnderflowException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/** CCDB-AS-1.0 Dictionary adapter with a whole-map dependency and segmented RLE IDs. */
public final class DictionarySegmentAdapter implements EncodingSegmentAdapter {

  private static final int ALIGNED_MASK = 0x80;
  private static final int ENCODING_ID = Byte.toUnsignedInt(TSEncoding.DICTIONARY.serialize());

  private final TSDataType dataType;
  private final boolean aligned;

  public DictionarySegmentAdapter(TSDataType dataType, boolean aligned) {
    if (dataType != TSDataType.TEXT && dataType != TSDataType.STRING) {
      malformed();
    }
    this.dataType = dataType;
    this.aligned = aligned;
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
        int start = parser.position();
        rowCount = parser.getInt();
        if (rowCount < 0 || rowCount > policy.getMaxLogicalPositions()) {
          malformed();
        }
        int bitmapLength = checkedBitmapLength(rowCount);
        requireRemaining(parser, bitmapLength);
        nonNullCount = countAlignedValues(parser, bitmapLength, rowCount);
        parser.position(parser.position() + bitmapLength);
        alignedPrefix = new Slice(start, parser.position() - start);
      }

      int mapStart = parser.position();
      DictionaryMap dictionary = readDictionaryMap(parser, policy);
      Slice mapSlice = new Slice(mapStart, parser.position() - mapStart);
      if (!parser.hasRemaining()) {
        malformed();
      }

      ByteBuffer encodedIds = parser.slice().order(ByteOrder.BIG_ENDIAN);
      RleSegmentAdapter rleAdapter = new RleSegmentAdapter(TSDataType.INT32, false, false);
      EncodingAnalysis idsAnalysis = rleAdapter.analyze(encodedIds, pageIdentity, policy);
      if (idsAnalysis.getSegments().size() < 2
          || idsAnalysis.getSegments().get(0).getKind() != SegmentKind.ENCODING_PREFIX) {
        malformed();
      }
      int valueCount = idsAnalysis.getDirectoryLogicalCount();
      if (aligned && nonNullCount != valueCount) {
        malformed();
      }
      validateIds(dictionary.entries.size(), idsAnalysis);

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

      ByteBuffer mapPlaintext = slice(original, mapSlice);
      segments.add(
          new PlaintextSegmentSpec(
              SegmentKind.DICT_VALUES,
              mapPlaintext,
              0,
              dictionary.entries.size(),
              false,
              0,
              0,
              dictionary.entries.size(),
              mapSlice.length,
              alignedDependency));
      SegmentDependency dictionaryDependency =
          SegmentDependency.forProducer(
              pageIdentity, SegmentKind.DICT_VALUES, segments.size() - 1, mapPlaintext);
      dependencies.add(dictionaryDependency.getDirectoryRecord());

      PlaintextSegmentSpec oldPrefix = idsAnalysis.getSegments().get(0);
      ByteBuffer idPrefixPlaintext = oldPrefix.getPlaintext();
      segments.add(
          new PlaintextSegmentSpec(
              SegmentKind.ENCODING_PREFIX,
              idPrefixPlaintext,
              0,
              valueCount,
              false,
              0,
              0,
              oldPrefix.getCodecParameter0(),
              oldPrefix.getCodecParameter1(),
              dictionaryDependency));
      SegmentDependency prefixDependency =
          SegmentDependency.forProducer(
              pageIdentity, SegmentKind.ENCODING_PREFIX, segments.size() - 1, idPrefixPlaintext);
      dependencies.add(prefixDependency.getDirectoryRecord());

      for (int i = 1; i < idsAnalysis.getSegments().size(); i++) {
        PlaintextSegmentSpec run = idsAnalysis.getSegments().get(i);
        if (run.getKind() != SegmentKind.RLE_RUNS) {
          malformed();
        }
        segments.add(
            new PlaintextSegmentSpec(
                SegmentKind.DICT_IDS,
                run.getPlaintext(),
                run.getLogicalStart(),
                run.getLogicalCount(),
                false,
                0,
                0,
                run.getCodecParameter0(),
                run.getCodecParameter1(),
                prefixDependency));
      }

      return idsAnalysis.isBytePreserving()
          ? new EncodingAnalysis(
              original, segments, dependencies, aligned ? rowCount : valueCount, false, 0, 0)
          : EncodingAnalysis.losslesslyReframed(
              original, segments, dependencies, aligned ? rowCount : valueCount, false, 0, 0);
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
    if (descriptor.getSegmentKind() != SegmentKind.DICT_IDS
        || descriptor.getEncodingId() != ENCODING_ID
        || descriptor.getDataTypeId() != Byte.toUnsignedInt(dataType.getType())
        || descriptor.getCodecParameter1() != 0) {
      malformed();
    }
    verifiedDependencies.verifyRequiredDependency(descriptor);

    ByteBuffer verifiedMap = verifiedDependencies.requireKind(SegmentKind.DICT_VALUES);
    DictionaryMap dictionary =
        readDictionaryMap(
            verifiedMap,
            new SegmentPolicy(
                1,
                SegmentPolicy.DEFAULT_MAX_PAGE_BYTES,
                SegmentPolicy.DEFAULT_MAX_LOGICAL_POSITIONS));
    if (verifiedMap.hasRemaining()) {
      malformed();
    }
    ByteBuffer prefix = verifiedDependencies.require(descriptor);
    Prefix idPrefix = readIdPrefix(prefix);
    if (prefix.hasRemaining() || descriptor.getCodecParameter0() != idPrefix.bitWidth) {
      malformed();
    }

    ByteBuffer runPlaintext = segment.getPlaintext();
    byte[] synthetic = syntheticRlePackage(runPlaintext, idPrefix.bitWidth);
    PageIdentity identity = identity(descriptor);
    EncodingAnalysis validation =
        new RleSegmentAdapter(TSDataType.INT32, false, false)
            .analyze(
                ByteBuffer.wrap(synthetic),
                identity,
                new SegmentPolicy(
                    Integer.MAX_VALUE,
                    SegmentPolicy.DEFAULT_MAX_PAGE_BYTES,
                    SegmentPolicy.DEFAULT_MAX_LOGICAL_POSITIONS));
    if (validation.getDirectoryLogicalCount() != descriptor.getLogicalCount()
        || validation.getSegments().size() != 2) {
      malformed();
    }

    return decodeDictionaryColumns(
        ByteBuffer.wrap(synthetic), dictionary, descriptor.getLogicalCount());
  }

  /** Maps authenticated aligned rows to the corresponding non-null dictionary ID range. */
  public static ValueRange alignedRowsToIds(
      ByteBuffer verifiedAlignedBitmap, int rowStartInclusive, int rowEndExclusive) {
    AlignedBitmapIndex.ValueRange range =
        AlignedBitmapIndex.parse(verifiedAlignedBitmap)
            .mapRange(rowStartInclusive, rowEndExclusive);
    return new ValueRange(range.getStart(), range.getCount());
  }

  private static void validateIds(int dictionarySize, EncodingAnalysis idsAnalysis) {
    PlaintextSegmentSpec prefix = idsAnalysis.getSegments().get(0);
    ByteBuffer prefixPlaintext = prefix.getPlaintext();
    Prefix parsedPrefix = readIdPrefix(prefixPlaintext);
    if (prefixPlaintext.hasRemaining()) {
      malformed();
    }
    int decodedCount = 0;
    for (int i = 1; i < idsAnalysis.getSegments().size(); i++) {
      PlaintextSegmentSpec runs = idsAnalysis.getSegments().get(i);
      byte[] synthetic = syntheticRlePackage(runs.getPlaintext(), parsedPrefix.bitWidth);
      ByteBuffer input = ByteBuffer.wrap(synthetic);
      IntRleDecoder decoder = new IntRleDecoder();
      try {
        while (decoder.hasNext(input)) {
          Column ids = decoder.readColumn(input, TSDataType.INT32);
          for (int position = 0; position < ids.getPositionCount(); position++) {
            int id = ids.getInt(position);
            if (id < 0 || id >= dictionarySize) {
              malformed();
            }
          }
          decodedCount = Math.addExact(decodedCount, ids.getPositionCount());
        }
      } catch (IOException | RuntimeException e) {
        throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT, e);
      }
    }
    if (decodedCount != idsAnalysis.getDirectoryLogicalCount()) {
      malformed();
    }
  }

  private Column decodeDictionaryColumns(
      ByteBuffer syntheticRle, DictionaryMap dictionary, int expectedCount) {
    BinaryColumn dictionaryColumn =
        new BinaryColumn(
            dictionary.entries.size(), Optional.empty(), dictionary.entries.toArray(new Binary[0]));
    IntRleDecoder decoder = new IntRleDecoder();
    SegmentedColumnBuilder builder = new SegmentedColumnBuilder(null, expectedCount, dataType);
    int count = 0;
    try {
      while (decoder.hasNext(syntheticRle)) {
        Column ids = decoder.readColumn(syntheticRle, TSDataType.INT32);
        Column decoded;
        if (ids instanceof RunLengthEncodedColumn) {
          int id = ids.getInt(0);
          requireId(id, dictionary.entries.size());
          decoded =
              new RunLengthEncodedColumn(dictionaryColumn.getRegion(id, 1), ids.getPositionCount());
        } else {
          int[] rawIds = ((IntColumn) ids).getInts();
          for (int id : rawIds) {
            requireId(id, dictionary.entries.size());
          }
          decoded = DictionaryColumn.create(rawIds.length, dictionaryColumn, rawIds);
          if (decoded instanceof DictionaryColumn) {
            decoded = ((DictionaryColumn) decoded).compact();
          }
        }
        builder.appendSegment(decoded);
        count = Math.addExact(count, ids.getPositionCount());
      }
    } catch (IOException | RuntimeException e) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT, e);
    }
    if (syntheticRle.hasRemaining() || count != expectedCount) {
      malformed();
    }
    return builder.build();
  }

  private static DictionaryMap readDictionaryMap(ByteBuffer input, SegmentPolicy policy) {
    int entryCount = readCanonicalVarInt(input);
    if (entryCount <= 0 || entryCount > policy.getMaxLogicalPositions()) {
      malformed();
    }
    List<Binary> entries = new ArrayList<>(entryCount);
    for (int i = 0; i < entryCount; i++) {
      int length = readCanonicalVarInt(input);
      if (length < 0 || length > policy.getMaxPageBytes()) {
        malformed();
      }
      requireRemaining(input, length);
      byte[] value = new byte[length];
      input.get(value);
      entries.add(new Binary(value));
    }
    return new DictionaryMap(entries);
  }

  private static Prefix readIdPrefix(ByteBuffer source) {
    int packageLength = readCanonicalUnsignedVarInt(source);
    if (packageLength < 1 || !source.hasRemaining()) {
      malformed();
    }
    int bitWidth = Byte.toUnsignedInt(source.get());
    if (bitWidth > Integer.SIZE || source.hasRemaining()) {
      malformed();
    }
    return new Prefix(bitWidth, packageLength);
  }

  private static byte[] syntheticRlePackage(ByteBuffer runs, int bitWidth) {
    ByteBuffer plaintext = runs.duplicate();
    ByteArrayOutputStream output = new ByteArrayOutputStream();
    ReadWriteForEncodingUtils.writeUnsignedVarInt(plaintext.remaining() + 1, output);
    output.write(bitWidth);
    byte[] runBytes = new byte[plaintext.remaining()];
    plaintext.get(runBytes);
    output.write(runBytes, 0, runBytes.length);
    return output.toByteArray();
  }

  private static PageIdentity identity(SegmentDescriptor descriptor) {
    return new PageIdentity(
        descriptor.getFileId(),
        descriptor.getFileEpoch(),
        descriptor.getManifestGeneration(),
        descriptor.getChunkGroupOrdinal(),
        descriptor.getChunkOrdinal(),
        descriptor.getPageOrdinal(),
        descriptor.getColumnOrdinal(),
        descriptor.getMeasurementIdentityCommitment());
  }

  private static int readCanonicalVarInt(ByteBuffer input) {
    int value = readCanonicalUnsignedVarInt(input);
    int decoded = value >>> 1;
    return (value & 1) == 0 ? decoded : ~decoded;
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

  private static int checkedBitmapLength(int logicalCount) {
    if (logicalCount < 0) {
      malformed();
    }
    long length = ((long) logicalCount + Byte.SIZE - 1) / Byte.SIZE;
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

  private static void requireId(int id, int dictionarySize) {
    if (id < 0 || id >= dictionarySize) {
      malformed();
    }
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

  private static void malformed() {
    throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
  }

  /** Exact logical ID cover corresponding to an aligned row range. */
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

  private static final class DictionaryMap {
    private final List<Binary> entries;

    private DictionaryMap(List<Binary> entries) {
      this.entries = entries;
    }
  }

  private static final class Prefix {
    private final int bitWidth;

    @SuppressWarnings("unused")
    private final int packageLength;

    private Prefix(int bitWidth, int packageLength) {
      this.bitWidth = bitWidth;
      this.packageLength = packageLength;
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
}
