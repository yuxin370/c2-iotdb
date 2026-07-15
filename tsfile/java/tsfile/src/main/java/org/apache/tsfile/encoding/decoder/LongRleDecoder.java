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

package org.apache.tsfile.encoding.decoder;

import org.apache.tsfile.block.column.Column;
import org.apache.tsfile.common.conf.TSFileConfig;
import org.apache.tsfile.encoding.bitpacking.LongPacker;
import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.exception.encoding.TsFileDecodingException;
import org.apache.tsfile.i18n.Messages;
import org.apache.tsfile.read.common.block.column.LongColumn;
import org.apache.tsfile.read.common.block.column.RunLengthEncodedColumn;
import org.apache.tsfile.utils.ReadWriteForEncodingUtils;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.Optional;

/** Decoder for long value using rle or bit-packing. */
public class LongRleDecoder extends RleDecoder {

  private static final Logger logger = LoggerFactory.getLogger(LongRleDecoder.class);

  /** current value for rle repeated value. */
  private long currentValue;

  /** buffer to save all values in group using bit-packing. */
  private long[] currentBuffer;

  /** packer for unpacking long value. */
  private LongPacker packer;

  public LongRleDecoder() {
    super();
    currentValue = 0;
  }

  /**
   * read a long value from InputStream.
   *
   * @param buffer - InputStream
   * @return value - current valid value
   */
  @Override
  public long readLong(ByteBuffer buffer) {
    if (!isLengthAndBitWidthReaded) {
      // start to read a new rle+bit-packing pattern
      readLengthAndBitWidth(buffer);
    }

    if (currentCount == 0) {
      try {
        readNext();
      } catch (IOException e) {
        logger.error(Messages.get("log.encoding.long_rle_decoder_read_error"), length, bitWidth, e);
      }
    }
    --currentCount;
    long result;
    switch (mode) {
      case RLE:
        result = currentValue;
        break;
      case BIT_PACKED:
        result = currentBuffer[bitPackingNum - currentCount - 1];
        break;
      default:
        throw new TsFileDecodingException(
            Messages.format("error.encoding.rle_decoder_invalid_mode_long", mode));
    }

    if (!hasNextPackage()) {
      isLengthAndBitWidthReaded = false;
    }
    return result;
  }

  @Override
  public boolean supportsDirectColumnDecode() {
    return true;
  }

  @Override
  public Column readColumn(ByteBuffer buffer, TSDataType dataType) throws IOException {
    if (!isLengthAndBitWidthReaded) {
      readLengthAndBitWidth(buffer);
    }
    if (currentCount == 0) {
      readNext();
    }

    int valueCount = currentCount;
    Column result;
    switch (mode) {
      case RLE:
        result =
            new RunLengthEncodedColumn(
                new LongColumn(1, Optional.empty(), new long[] {currentValue}), valueCount);
        break;
      case BIT_PACKED:
        int start = bitPackingNum - currentCount;
        long[] values = Arrays.copyOfRange(currentBuffer, start, bitPackingNum);
        result = new LongColumn(values.length, Optional.empty(), values);
        break;
      default:
        throw new TsFileDecodingException(
            Messages.format("error.encoding.rle_decoder_invalid_mode_long", mode));
    }

    if (dataType != TSDataType.INT64 && dataType != TSDataType.TIMESTAMP) {
      throw new TsFileDecodingException(
          Messages.format("error.encoding.column_decode_unsupported_type", dataType));
    }
    currentCount = 0;
    if (!hasNextPackage()) {
      isLengthAndBitWidthReaded = false;
    }
    return result;
  }

  @Override
  protected void initPacker() {
    packer = new LongPacker(bitWidth);
  }

  @Override
  protected void readNumberInRle() throws IOException {
    currentValue =
        ReadWriteForEncodingUtils.readLongLittleEndianPaddedOnBitWidth(byteCache, bitWidth);
  }

  @Override
  protected void readBitPackingBuffer(int bitPackedGroupCount, int lastBitPackedNum) {
    currentBuffer = new long[bitPackedGroupCount * TSFileConfig.RLE_MIN_REPEATED_NUM];
    byte[] bytes = new byte[bitPackedGroupCount * bitWidth];
    int bytesToRead = bitPackedGroupCount * bitWidth;
    bytesToRead = Math.min(bytesToRead, byteCache.remaining());
    byteCache.get(bytes, 0, bytesToRead);

    // save all long values in currentBuffer
    packer.unpackAllValues(bytes, bytesToRead, currentBuffer);
  }
}
