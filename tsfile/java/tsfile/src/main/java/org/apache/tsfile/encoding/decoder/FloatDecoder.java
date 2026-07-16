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
import org.apache.tsfile.encoding.encoder.FloatEncoder;
import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.exception.encoding.TsFileDecodingException;
import org.apache.tsfile.file.metadata.enums.TSEncoding;
import org.apache.tsfile.i18n.Messages;
import org.apache.tsfile.read.common.block.column.DeltaEncodedColumn;
import org.apache.tsfile.read.common.block.column.DoubleColumn;
import org.apache.tsfile.read.common.block.column.FloatColumn;
import org.apache.tsfile.read.common.block.column.RunLengthEncodedColumn;
import org.apache.tsfile.read.common.block.column.SegmentedColumnBuilder;
import org.apache.tsfile.utils.Binary;
import org.apache.tsfile.utils.BitMap;
import org.apache.tsfile.utils.ReadWriteForEncodingUtils;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.Optional;

/**
 * Decoder for float or double value using rle or two diff. For more info about encoding pattern,
 * see{@link FloatEncoder}
 */
public class FloatDecoder extends Decoder {

  private static final Logger logger = LoggerFactory.getLogger(FloatDecoder.class);
  private final Decoder decoder;

  /** maxPointValue = 10^(maxPointNumber). maxPointNumber can be read from the stream. */
  private double maxPointValue;

  /** flag that indicates whether we have read maxPointNumber and calculated maxPointValue. */
  private boolean isMaxPointNumberRead;

  private BitMap isUnderflowInfo;
  private BitMap valueItselfOverflowInfo;
  private int position = 0;

  public FloatDecoder(TSEncoding encodingType, TSDataType dataType) {
    super(encodingType);
    if (encodingType == TSEncoding.RLE) {
      if (dataType == TSDataType.FLOAT) {
        decoder = new IntRleDecoder();
        logger.debug(Messages.get("log.encoding.float_decoder_init_int_rle"));
      } else if (dataType == TSDataType.DOUBLE) {
        decoder = new LongRleDecoder();
        logger.debug(Messages.get("log.encoding.float_decoder_init_long_rle"));
      } else {
        throw new TsFileDecodingException(
            Messages.format("error.encoding.float_encoder_unsupported_type", dataType));
      }
    } else if (encodingType == TSEncoding.TS_2DIFF) {
      if (dataType == TSDataType.FLOAT) {
        decoder = new DeltaBinaryDecoder.IntDeltaDecoder();
        logger.debug(Messages.get("log.encoding.float_decoder_init_int_delta"));
      } else if (dataType == TSDataType.DOUBLE) {
        decoder = new DeltaBinaryDecoder.LongDeltaDecoder();
        logger.debug(Messages.get("log.encoding.float_decoder_init_long_delta"));
      } else {
        throw new TsFileDecodingException(
            Messages.format("error.encoding.float_encoder_unsupported_type", dataType));
      }
    } else if (encodingType == TSEncoding.RLBE) {
      if (dataType == TSDataType.FLOAT) {
        decoder = new IntRLBEDecoder();
        logger.debug(Messages.get("log.encoding.float_decoder_init_int_rlbe"));
      } else if (dataType == TSDataType.DOUBLE) {
        decoder = new LongRLBEDecoder();
        logger.debug(Messages.get("log.encoding.float_decoder_init_long_rlbe"));
      } else {
        throw new TsFileDecodingException(
            Messages.format("error.encoding.float_encoder_unsupported_type", dataType));
      }
    } else {
      throw new TsFileDecodingException(
          Messages.format("error.encoding.float_decoder_unsupported_encoding", encodingType));
    }
    isMaxPointNumberRead = false;
  }

  @Override
  public float readFloat(ByteBuffer buffer) {
    readMaxPointValue(buffer);
    int value = decoder.readInt(buffer);
    if (valueItselfOverflowInfo != null && valueItselfOverflowInfo.isMarked(position)) {
      position++;
      return Float.intBitsToFloat(value);
    }
    double result = value / getMaxPointValue();
    position++;
    return (float) result;
  }

  @Override
  public double readDouble(ByteBuffer buffer) {
    readMaxPointValue(buffer);
    long value = decoder.readLong(buffer);
    if (valueItselfOverflowInfo != null && valueItselfOverflowInfo.isMarked(position)) {
      position++;
      return Double.longBitsToDouble(value);
    }
    double result = value / getMaxPointValue();
    position++;
    return result;
  }

  @Override
  public boolean supportsDirectColumnDecode() {
    return decoder.supportsDirectColumnDecode();
  }

  @Override
  public Column readColumn(ByteBuffer buffer, TSDataType dataType) throws IOException {
    readMaxPointValue(buffer);
    TSDataType encodedType;
    switch (dataType) {
      case FLOAT:
        encodedType = TSDataType.INT32;
        break;
      case DOUBLE:
        encodedType = TSDataType.INT64;
        break;
      default:
        throw new TsFileDecodingException(
            Messages.format("error.encoding.column_decode_unsupported_type", dataType));
    }

    Column encoded = decoder.readColumn(buffer, encodedType);
    int segmentStart = position;
    position += encoded.getPositionCount();
    if (encoded instanceof RunLengthEncodedColumn) {
      return convertRunLengthEncodedColumn(encoded, dataType, segmentStart);
    }
    if (encoded instanceof DeltaEncodedColumn
        && usesUniformConversion(segmentStart, encoded.getPositionCount())) {
      boolean rawFloatingPointBits =
          valueItselfOverflowInfo != null && valueItselfOverflowInfo.isMarked(segmentStart);
      return ((DeltaEncodedColumn) encoded)
          .toFloatingPoint(dataType, getMaxPointValue(segmentStart), rawFloatingPointBits);
    }
    return convertValues(encoded, dataType, segmentStart);
  }

  private Column convertRunLengthEncodedColumn(
      Column encoded, TSDataType dataType, int segmentStart) {
    int positionCount = encoded.getPositionCount();
    if (usesUniformConversion(segmentStart, positionCount)) {
      return new RunLengthEncodedColumn(
          convertSingleValue(encoded, dataType, segmentStart), positionCount);
    }

    SegmentedColumnBuilder builder = new SegmentedColumnBuilder(null, positionCount, dataType);
    int runStart = 0;
    boolean previousUnderflow = isUnderflowInfo != null && isUnderflowInfo.isMarked(segmentStart);
    boolean previousOverflow =
        valueItselfOverflowInfo != null && valueItselfOverflowInfo.isMarked(segmentStart);
    for (int i = 1; i < positionCount; i++) {
      boolean currentUnderflow =
          isUnderflowInfo != null && isUnderflowInfo.isMarked(segmentStart + i);
      boolean currentOverflow =
          valueItselfOverflowInfo != null && valueItselfOverflowInfo.isMarked(segmentStart + i);
      if (currentUnderflow != previousUnderflow || currentOverflow != previousOverflow) {
        builder.appendRepeatedValue(
            convertSingleValue(encoded, dataType, segmentStart + runStart), i - runStart);
        runStart = i;
        previousUnderflow = currentUnderflow;
        previousOverflow = currentOverflow;
      }
    }
    builder.appendRepeatedValue(
        convertSingleValue(encoded, dataType, segmentStart + runStart), positionCount - runStart);
    return builder.build();
  }

  private boolean usesUniformConversion(int start, int count) {
    if (count < 2 || (isUnderflowInfo == null && valueItselfOverflowInfo == null)) {
      return true;
    }
    boolean firstUnderflow = isUnderflowInfo != null && isUnderflowInfo.isMarked(start);
    boolean firstOverflow =
        valueItselfOverflowInfo != null && valueItselfOverflowInfo.isMarked(start);
    for (int i = 1; i < count; i++) {
      if ((isUnderflowInfo != null && isUnderflowInfo.isMarked(start + i)) != firstUnderflow
          || (valueItselfOverflowInfo != null && valueItselfOverflowInfo.isMarked(start + i))
              != firstOverflow) {
        return false;
      }
    }
    return true;
  }

  private Column convertSingleValue(Column encoded, TSDataType dataType, int absolutePosition) {
    if (dataType == TSDataType.FLOAT) {
      return new FloatColumn(
          1, Optional.empty(), new float[] {decodeFloat(encoded.getInt(0), absolutePosition)});
    }
    return new DoubleColumn(
        1, Optional.empty(), new double[] {decodeDouble(encoded.getLong(0), absolutePosition)});
  }

  private Column convertValues(Column encoded, TSDataType dataType, int segmentStart) {
    int count = encoded.getPositionCount();
    if (isUnderflowInfo == null && valueItselfOverflowInfo == null) {
      return convertValuesWithUniformScale(encoded, dataType, count);
    }
    if (dataType == TSDataType.FLOAT) {
      float[] values = new float[count];
      for (int i = 0; i < count; i++) {
        values[i] = decodeFloat(encoded.getInt(i), segmentStart + i);
      }
      return new FloatColumn(count, Optional.empty(), values);
    }

    double[] values = new double[count];
    for (int i = 0; i < count; i++) {
      values[i] = decodeDouble(encoded.getLong(i), segmentStart + i);
    }
    return new DoubleColumn(count, Optional.empty(), values);
  }

  private Column convertValuesWithUniformScale(
      Column encoded, TSDataType dataType, int positionCount) {
    if (dataType == TSDataType.FLOAT) {
      float[] values = new float[positionCount];
      for (int i = 0; i < positionCount; i++) {
        values[i] = (float) (encoded.getInt(i) / maxPointValue);
      }
      return new FloatColumn(positionCount, Optional.empty(), values);
    }

    double[] values = new double[positionCount];
    for (int i = 0; i < positionCount; i++) {
      values[i] = encoded.getLong(i) / maxPointValue;
    }
    return new DoubleColumn(positionCount, Optional.empty(), values);
  }

  private float decodeFloat(int value, int absolutePosition) {
    if (valueItselfOverflowInfo != null && valueItselfOverflowInfo.isMarked(absolutePosition)) {
      return Float.intBitsToFloat(value);
    }
    return (float) (value / getMaxPointValue(absolutePosition));
  }

  private double decodeDouble(long value, int absolutePosition) {
    if (valueItselfOverflowInfo != null && valueItselfOverflowInfo.isMarked(absolutePosition)) {
      return Double.longBitsToDouble(value);
    }
    return value / getMaxPointValue(absolutePosition);
  }

  private double getMaxPointValue() {
    return getMaxPointValue(position);
  }

  private double getMaxPointValue(int absolutePosition) {
    if (isUnderflowInfo == null) {
      return maxPointValue;
    } else {
      return isUnderflowInfo.isMarked(absolutePosition) ? maxPointValue : 1;
    }
  }

  private void readMaxPointValue(ByteBuffer buffer) {
    if (!isMaxPointNumberRead) {
      int maxPointNumber = ReadWriteForEncodingUtils.readUnsignedVarInt(buffer);
      if (maxPointNumber == Integer.MAX_VALUE) {
        int size = ReadWriteForEncodingUtils.readUnsignedVarInt(buffer);
        byte[] tmp = new byte[size / 8 + 1];
        buffer.get(tmp, 0, size / 8 + 1);
        isUnderflowInfo = new BitMap(size, tmp);
        maxPointNumber = ReadWriteForEncodingUtils.readUnsignedVarInt(buffer);
        maxPointValue = Math.pow(10, maxPointNumber);
      } else if (maxPointNumber == Integer.MAX_VALUE - 1) {
        int size = ReadWriteForEncodingUtils.readUnsignedVarInt(buffer);
        byte[] tmp = new byte[size / 8 + 1];
        buffer.get(tmp, 0, size / 8 + 1);
        isUnderflowInfo = new BitMap(size, tmp);
        tmp = new byte[size / 8 + 1];
        buffer.get(tmp, 0, size / 8 + 1);
        valueItselfOverflowInfo = new BitMap(size, tmp);
        maxPointNumber = ReadWriteForEncodingUtils.readUnsignedVarInt(buffer);
        maxPointValue = Math.pow(10, maxPointNumber);
      } else if (maxPointNumber <= 0) {
        maxPointValue = 1;
      } else {
        maxPointValue = Math.pow(10, maxPointNumber);
      }
      isMaxPointNumberRead = true;
    }
  }

  @Override
  public boolean hasNext(ByteBuffer buffer) throws IOException {
    if (decoder == null) {
      return false;
    }
    return decoder.hasNext(buffer);
  }

  @Override
  public Binary readBinary(ByteBuffer buffer) {
    throw new TsFileDecodingException(
        Messages.format("error.encoding.float_decoder_method_not_supported", "readBinary"));
  }

  @Override
  public boolean readBoolean(ByteBuffer buffer) {
    throw new TsFileDecodingException(
        Messages.format("error.encoding.float_decoder_method_not_supported", "readBoolean"));
  }

  @Override
  public short readShort(ByteBuffer buffer) {
    throw new TsFileDecodingException(
        Messages.format("error.encoding.float_decoder_method_not_supported", "readShort"));
  }

  @Override
  public int readInt(ByteBuffer buffer) {
    throw new TsFileDecodingException(
        Messages.format("error.encoding.float_decoder_method_not_supported", "readInt"));
  }

  @Override
  public long readLong(ByteBuffer buffer) {
    throw new TsFileDecodingException(
        Messages.format("error.encoding.float_decoder_method_not_supported", "readLong"));
  }

  @Override
  public void reset() {
    this.decoder.reset();
    this.isMaxPointNumberRead = false;
    this.isUnderflowInfo = null;
    this.valueItselfOverflowInfo = null;
    this.maxPointValue = 0;
    this.position = 0;
  }
}
