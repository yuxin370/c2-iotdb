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
import org.apache.tsfile.common.conf.TSFileDescriptor;
import org.apache.tsfile.compress.IUnCompressor;
import org.apache.tsfile.encoding.decoder.Decoder;
import org.apache.tsfile.encrypt.segment.SecureFormatError;
import org.apache.tsfile.encrypt.segment.SecureFormatException;
import org.apache.tsfile.encrypt.segment.SegmentDescriptor;
import org.apache.tsfile.encrypt.segment.VerifiedCompressedSegment;
import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.file.metadata.enums.CompressionType;
import org.apache.tsfile.file.metadata.enums.TSEncoding;
import org.apache.tsfile.read.common.block.column.SegmentedColumnBuilder;
import org.apache.tsfile.read.common.type.TypeFactory;
import org.apache.tsfile.read.telemetry.QueryExecutionTelemetry;
import org.apache.tsfile.utils.ReadWriteForEncodingUtils;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.Arrays;

/** One authenticated whole page shared by its time and value query phases. */
public final class VerifiedWholePage implements AutoCloseable {
  private final VerifiedCompressedSegment verified;
  private final SegmentDescriptor descriptor;
  private final ByteBuffer encoded;
  private final QueryExecutionTelemetry queryTelemetry;
  private byte[] expanded;
  private AlignedBitmapIndex bitmap;

  /** Takes ownership of the verified payload and releases it when the page scope ends. */
  public VerifiedWholePage(VerifiedCompressedSegment verified, int uncompressedSize)
      throws IOException {
    this(verified, uncompressedSize, QueryExecutionTelemetry.NONE);
  }

  public VerifiedWholePage(
      VerifiedCompressedSegment verified,
      int uncompressedSize,
      QueryExecutionTelemetry queryTelemetry)
      throws IOException {
    this.verified = verified;
    this.queryTelemetry = queryTelemetry;
    descriptor = verified.getDescriptor();
    try {
      if (uncompressedSize < 0 || uncompressedSize > SegmentPolicy.DEFAULT_MAX_PAGE_BYTES) {
        malformed();
      }
      ByteBuffer stored = verified.getPlaintext();
      CompressionType compression =
          CompressionType.deserialize((byte) descriptor.getCompressionId());
      if (compression == CompressionType.UNCOMPRESSED) {
        if (stored.remaining() != uncompressedSize) {
          malformed();
        }
        encoded = stored;
      } else {
        long startNanos = queryTelemetry != QueryExecutionTelemetry.NONE ? System.nanoTime() : 0;
        expanded = new byte[uncompressedSize];
        byte[] compressed = new byte[stored.remaining()];
        stored.get(compressed);
        int count;
        try {
          count =
              IUnCompressor.getUnCompressor(compression)
                  .uncompress(compressed, 0, compressed.length, expanded, 0);
        } finally {
          Arrays.fill(compressed, (byte) 0);
        }
        if (count != uncompressedSize) {
          malformed();
        }
        if (queryTelemetry != QueryExecutionTelemetry.NONE) {
          queryTelemetry.recordOuterDecompression(
              compressed.length, uncompressedSize, System.nanoTime() - startNanos);
        }
        encoded = ByteBuffer.wrap(expanded).asReadOnlyBuffer();
        verified.close();
      }
    } catch (IOException | RuntimeException e) {
      close();
      throw e;
    }
  }

  public AlignedBitmapIndex getBitmap() {
    if (bitmap == null) {
      ByteBuffer input = encoded.duplicate();
      if (input.remaining() < Integer.BYTES) {
        malformed();
      }
      int rows = input.getInt();
      if (rows < 0 || rows > SegmentPolicy.DEFAULT_MAX_LOGICAL_POSITIONS) {
        malformed();
      }
      int length = Integer.BYTES + (rows + Byte.SIZE - 1) / Byte.SIZE;
      if (length > encoded.remaining()) {
        malformed();
      }
      input.position(0).limit(length);
      bitmap = AlignedBitmapIndex.parse(input);
      if (bitmap.getNonNullCount() != descriptor.getLogicalCount()) {
        malformed();
      }
    }
    return bitmap;
  }

  public Column readColumn(QueryIntent intent, TSDataType dataType) throws IOException {
    long startNanos = queryTelemetry != QueryExecutionTelemetry.NONE ? System.nanoTime() : 0;
    Column result = decodeColumn(intent, dataType);
    if (queryTelemetry != QueryExecutionTelemetry.NONE) {
      queryTelemetry.recordCompColumnConstruction(
          result.getRetainedSizeInBytes(), System.nanoTime() - startNanos);
    }
    return result;
  }

  private Column decodeColumn(QueryIntent intent, TSDataType dataType) throws IOException {
    ByteBuffer input = encoded.duplicate();
    int count = descriptor.getLogicalCount();
    int role = intent.getSegmentFeatureFlagsValue() & SegmentDescriptor.STREAM_ROLE_MASK;
    TSEncoding encoding = TSEncoding.deserialize((byte) descriptor.getEncodingId());
    if (role == SegmentDescriptor.STREAM_ROLE_TIME || role == SegmentDescriptor.STREAM_ROLE_VALUE) {
      int timeBytes = ReadWriteForEncodingUtils.readUnsignedVarInt(input);
      if (timeBytes < 0 || timeBytes > input.remaining()) {
        malformed();
      }
      if (role == SegmentDescriptor.STREAM_ROLE_TIME) {
        input.limit(input.position() + timeBytes);
        encoding = TSEncoding.valueOf(TSFileDescriptor.getInstance().getConfig().getTimeEncoder());
      } else {
        input.position(input.position() + timeBytes);
      }
    } else if (intent.isAligned()) {
      AlignedBitmapIndex index = getBitmap();
      input.position(Integer.BYTES + (index.getRowCount() + Byte.SIZE - 1) / Byte.SIZE);
      count = index.getNonNullCount();
    }
    Decoder decoder = Decoder.getDecoderByType(encoding, dataType);
    if (decoder.supportsDirectColumnDecode()) {
      SegmentedColumnBuilder builder = new SegmentedColumnBuilder(null, count, dataType);
      int positions = 0;
      while (decoder.hasNext(input)) {
        Column segment = decoder.readColumn(input, dataType);
        positions = Math.addExact(positions, segment.getPositionCount());
        if (positions > count) {
          malformed();
        }
        builder.appendRange(segment, 0, segment.getPositionCount());
      }
      if (positions != count || input.hasRemaining()) {
        malformed();
      }
      return builder.build();
    }
    ColumnBuilder builder = TypeFactory.getType(dataType).createColumnBuilder(count);
    for (int index = 0; index < count; index++) {
      switch (dataType) {
        case BOOLEAN:
          builder.writeBoolean(decoder.readBoolean(input));
          break;
        case INT32:
        case DATE:
          builder.writeInt(decoder.readInt(input));
          break;
        case INT64:
        case TIMESTAMP:
          builder.writeLong(decoder.readLong(input));
          break;
        case FLOAT:
          builder.writeFloat(decoder.readFloat(input));
          break;
        case DOUBLE:
          builder.writeDouble(decoder.readDouble(input));
          break;
        case TEXT:
        case STRING:
        case BLOB:
          builder.writeBinary(decoder.readBinary(input));
          break;
        default:
          throw new UnsupportedOperationException("Unsupported whole-page type: " + dataType);
      }
    }
    if (input.hasRemaining()) {
      malformed();
    }
    return builder.build();
  }

  @Override
  public void close() {
    verified.close();
    if (expanded != null) {
      Arrays.fill(expanded, (byte) 0);
    }
  }

  private static void malformed() {
    throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
  }
}
