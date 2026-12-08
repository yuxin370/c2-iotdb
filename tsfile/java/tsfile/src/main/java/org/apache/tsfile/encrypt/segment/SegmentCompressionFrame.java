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

package org.apache.tsfile.encrypt.segment;

import org.apache.tsfile.compress.ICompressor;
import org.apache.tsfile.compress.IUnCompressor;
import org.apache.tsfile.file.metadata.enums.CompressionType;
import org.apache.tsfile.read.telemetry.QueryExecutionTelemetry;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;

/** A small authenticated envelope for independently compressed encoded-column segments. */
public final class SegmentCompressionFrame {

  private static final int MAGIC = 0x53434631; // SCF1
  private static final int HEADER_SIZE = Integer.BYTES * 2;
  private static final int MAX_UNCOMPRESSED_SEGMENT_BYTES = 4 * 1024 * 1024;

  private SegmentCompressionFrame() {}

  /** Returns a frame only when independent compression reduces physical bytes. */
  public static ByteBuffer compressIfBeneficial(
      ByteBuffer plaintext, CompressionType compressionType) throws IOException {
    if (plaintext == null
        || compressionType == null
        || compressionType == CompressionType.UNCOMPRESSED
        || plaintext.remaining() > MAX_UNCOMPRESSED_SEGMENT_BYTES) {
      return null;
    }
    byte[] raw = new byte[plaintext.remaining()];
    plaintext.duplicate().get(raw);
    byte[] compressed = null;
    try {
      compressed = ICompressor.getCompressor(compressionType).compress(raw);
      if (compressed.length + HEADER_SIZE >= raw.length) {
        return null;
      }
      ByteBuffer frame =
          ByteBuffer.allocate(compressed.length + HEADER_SIZE).order(ByteOrder.BIG_ENDIAN);
      frame.putInt(MAGIC).putInt(raw.length).put(compressed).flip();
      return frame.asReadOnlyBuffer();
    } finally {
      Arrays.fill(raw, (byte) 0);
      if (compressed != null) {
        Arrays.fill(compressed, (byte) 0);
      }
    }
  }

  static byte[] open(
      ByteBuffer encodedFrame,
      CompressionType compressionType,
      FileCryptoContext context,
      QueryExecutionTelemetry queryTelemetry) {
    boolean measured = queryTelemetry != QueryExecutionTelemetry.NONE;
    long startNanos = measured ? System.nanoTime() : 0;
    if (encodedFrame == null
        || compressionType == null
        || compressionType == CompressionType.UNCOMPRESSED
        || context == null
        || encodedFrame.remaining() <= HEADER_SIZE) {
      malformed();
    }
    ByteBuffer frame = encodedFrame.duplicate().order(ByteOrder.BIG_ENDIAN);
    if (frame.getInt() != MAGIC) {
      malformed();
    }
    int rawLength = frame.getInt();
    if (rawLength <= 0 || rawLength > MAX_UNCOMPRESSED_SEGMENT_BYTES) {
      malformed();
    }
    byte[] compressed = new byte[frame.remaining()];
    frame.get(compressed);
    byte[] raw = context.borrowPlaintextBuffer(rawLength);
    boolean opened = false;
    try {
      int produced =
          IUnCompressor.getUnCompressor(compressionType)
              .uncompress(compressed, 0, compressed.length, raw, 0);
      if (produced != rawLength) {
        malformed();
      }
      if (measured) {
        queryTelemetry.recordOuterDecompression(
            compressed.length, rawLength, System.nanoTime() - startNanos);
      }
      opened = true;
      return raw;
    } catch (IOException | RuntimeException e) {
      if (e instanceof SecureFormatException) {
        throw (SecureFormatException) e;
      }
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT, e);
    } finally {
      Arrays.fill(compressed, (byte) 0);
      if (!opened) {
        context.releasePlaintextBuffer(raw);
      }
    }
  }

  private static void malformed() {
    throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
  }
}
