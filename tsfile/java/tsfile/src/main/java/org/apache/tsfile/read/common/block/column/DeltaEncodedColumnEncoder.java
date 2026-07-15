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

package org.apache.tsfile.read.common.block.column;

import org.apache.tsfile.block.column.Column;
import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.i18n.Messages;

import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;

public class DeltaEncodedColumnEncoder implements ColumnEncoder {

  @Override
  public Column readColumn(ByteBuffer input, TSDataType dataType, int positionCount) {
    int fullPositionCount = input.getInt();
    int arrayOffset = input.getInt();
    int packWidth = input.getInt();
    int packedLength = input.getInt();
    int deltaMultiplier = input.get();
    int numericHeaderLength =
        dataType == TSDataType.INT32 || dataType == TSDataType.DATE || dataType == TSDataType.FLOAT
            ? Integer.BYTES * 2
            : Long.BYTES * 2;
    int conversionHeaderLength =
        dataType == TSDataType.FLOAT || dataType == TSDataType.DOUBLE
            ? Double.BYTES + Byte.BYTES
            : 0;
    if (packedLength < 0
        || packedLength > input.remaining() - numericHeaderLength - conversionHeaderLength) {
      throw new IllegalArgumentException(
          Messages.format(
              "error.read.delta_col_invalid_serialized_length", packedLength, input.remaining()));
    }

    DeltaEncodedColumn fullColumn;
    if (dataType == TSDataType.INT32
        || dataType == TSDataType.DATE
        || dataType == TSDataType.FLOAT) {
      int firstValue = input.getInt();
      int minDeltaBase = input.getInt();
      double divisor = dataType == TSDataType.FLOAT ? input.getDouble() : 1;
      boolean rawFloatingPointBits = dataType == TSDataType.FLOAT && input.get() != 0;
      byte[] packedResiduals = new byte[packedLength];
      input.get(packedResiduals);
      fullColumn =
          DeltaEncodedColumn.createInt(
                  dataType == TSDataType.FLOAT ? TSDataType.INT32 : dataType,
                  firstValue,
                  minDeltaBase,
                  packWidth,
                  fullPositionCount - 1,
                  packedResiduals)
              .withDeltaMultiplier(deltaMultiplier);
      if (dataType == TSDataType.FLOAT) {
        fullColumn = fullColumn.toFloatingPoint(dataType, divisor, rawFloatingPointBits);
      }
    } else if (dataType == TSDataType.INT64
        || dataType == TSDataType.TIMESTAMP
        || dataType == TSDataType.DOUBLE) {
      long firstValue = input.getLong();
      long minDeltaBase = input.getLong();
      double divisor = dataType == TSDataType.DOUBLE ? input.getDouble() : 1;
      boolean rawFloatingPointBits = dataType == TSDataType.DOUBLE && input.get() != 0;
      byte[] packedResiduals = new byte[packedLength];
      input.get(packedResiduals);
      fullColumn =
          DeltaEncodedColumn.createLong(
                  dataType == TSDataType.DOUBLE ? TSDataType.INT64 : dataType,
                  firstValue,
                  minDeltaBase,
                  packWidth,
                  fullPositionCount - 1,
                  packedResiduals)
              .withDeltaMultiplier(deltaMultiplier);
      if (dataType == TSDataType.DOUBLE) {
        fullColumn = fullColumn.toFloatingPoint(dataType, divisor, rawFloatingPointBits);
      }
    } else {
      throw new IllegalArgumentException(
          Messages.format("error.read.delta_col_unsupported_type", dataType));
    }
    return fullColumn.getRegion(arrayOffset, positionCount);
  }

  @Override
  public void writeColumn(DataOutputStream output, Column column) throws IOException {
    if (!(column instanceof DeltaEncodedColumn)) {
      throw new IllegalArgumentException(
          Messages.format("error.read.delta_col_encoder_type", column.getClass().getSimpleName()));
    }
    DeltaEncodedColumn deltaColumn = (DeltaEncodedColumn) column;
    output.writeInt(deltaColumn.getFullPositionCount());
    output.writeInt(deltaColumn.getArrayOffset());
    output.writeInt(deltaColumn.getPackWidth());
    output.writeInt(deltaColumn.getPackedResiduals().length);
    output.writeByte(deltaColumn.getDeltaMultiplier());
    if (deltaColumn.getDataType() == TSDataType.INT32
        || deltaColumn.getDataType() == TSDataType.DATE
        || deltaColumn.getDataType() == TSDataType.FLOAT) {
      output.writeInt((int) deltaColumn.getFirstValue());
      output.writeInt((int) deltaColumn.getMinDeltaBase());
    } else {
      output.writeLong(deltaColumn.getFirstValue());
      output.writeLong(deltaColumn.getMinDeltaBase());
    }
    if (deltaColumn.getDataType() == TSDataType.FLOAT
        || deltaColumn.getDataType() == TSDataType.DOUBLE) {
      output.writeDouble(deltaColumn.getDivisor());
      output.writeBoolean(deltaColumn.usesRawFloatingPointBits());
    }
    output.write(deltaColumn.getPackedResiduals());
  }
}
