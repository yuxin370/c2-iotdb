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
import org.apache.tsfile.encoding.bitpacking.IntPacker;
import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.exception.encoding.TsFileDecodingException;
import org.apache.tsfile.i18n.Messages;
import org.apache.tsfile.read.common.block.column.BooleanColumn;
import org.apache.tsfile.read.common.block.column.IntColumn;
import org.apache.tsfile.read.common.block.column.RunLengthEncodedColumn;
import org.apache.tsfile.utils.ReadWriteForEncodingUtils;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.Optional;

/** Decoder for int value using rle or bit-packing. */
public class IntRleDecoder extends RleDecoder {

  private static final Logger logger = LoggerFactory.getLogger(IntRleDecoder.class);

  /** current value for rle repeated value. */
  private int currentValue;

  /** buffer to save all values in group using bit-packing. */
  private int[] currentBuffer;

  /** packer for unpacking int values. */
  private IntPacker packer;

  public IntRleDecoder() {
    super();
    currentValue = 0;
  }

  @Override
  public boolean readBoolean(ByteBuffer buffer) {
    return this.readInt(buffer) == 0 ? false : true;
  }

  /**
   * read an int value from InputStream.
   *
   * @param buffer - ByteBuffer
   * @return value - current valid value
   */
  @Override
  public int readInt(ByteBuffer buffer) {
    if (!isLengthAndBitWidthReaded) {
      // start to read a new rle+bit-packing pattern
      readLengthAndBitWidth(buffer);
    }

    if (currentCount == 0) {
      try {
        readNext();
      } catch (IOException e) {
        logger.error(Messages.get("log.encoding.int_rle_decoder_read_error"), length, bitWidth, e);
      }
    }
    --currentCount;
    int result;
    switch (mode) {
      case RLE:
        result = currentValue;
        break;
      case BIT_PACKED:
        result = currentBuffer[bitPackingNum - currentCount - 1];
        break;
      default:
        throw new TsFileDecodingException(
            Messages.format("error.encoding.rle_decoder_invalid_mode_int", mode));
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
        result = new RunLengthEncodedColumn(singleValueColumn(currentValue, dataType), valueCount);
        break;
      case BIT_PACKED:
        int start = bitPackingNum - currentCount;
        result = arrayColumn(Arrays.copyOfRange(currentBuffer, start, bitPackingNum), dataType);
        break;
      default:
        throw new TsFileDecodingException(
            Messages.format("error.encoding.rle_decoder_invalid_mode_int", mode));
    }

    currentCount = 0;
    if (!hasNextPackage()) {
      isLengthAndBitWidthReaded = false;
    }
    return result;
  }

  private Column singleValueColumn(int value, TSDataType dataType) {
    switch (dataType) {
      case BOOLEAN:
        return new BooleanColumn(1, Optional.empty(), new boolean[] {value != 0});
      case INT32:
      case DATE:
        return new IntColumn(1, Optional.empty(), new int[] {value}, dataType);
      default:
        throw new TsFileDecodingException(
            Messages.format("error.encoding.column_decode_unsupported_type", dataType));
    }
  }

  private Column arrayColumn(int[] values, TSDataType dataType) {
    switch (dataType) {
      case BOOLEAN:
        boolean[] booleans = new boolean[values.length];
        for (int i = 0; i < values.length; i++) {
          booleans[i] = values[i] != 0;
        }
        return new BooleanColumn(booleans.length, Optional.empty(), booleans);
      case INT32:
      case DATE:
        return new IntColumn(values.length, Optional.empty(), values, dataType);
      default:
        throw new TsFileDecodingException(
            Messages.format("error.encoding.column_decode_unsupported_type", dataType));
    }
  }

  @Override
  protected void initPacker() {
    packer = new IntPacker(bitWidth);
  }

  @Override
  protected void readNumberInRle() throws IOException {
    currentValue =
        ReadWriteForEncodingUtils.readIntLittleEndianPaddedOnBitWidth(byteCache, bitWidth);
  }

  @Override
  protected void readBitPackingBuffer(int bitPackedGroupCount, int lastBitPackedNum) {
    currentBuffer = new int[bitPackedGroupCount * TSFileConfig.RLE_MIN_REPEATED_NUM];
    byte[] bytes = new byte[bitPackedGroupCount * bitWidth];
    int bytesToRead = bitPackedGroupCount * bitWidth;
    bytesToRead = Math.min(bytesToRead, byteCache.remaining());
    byteCache.get(bytes, 0, bytesToRead);

    // save all int values in currentBuffer
    packer.unpackAllValues(bytes, bytesToRead, currentBuffer);
  }
}
