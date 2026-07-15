/*
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements.  See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership.  The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */

package org.apache.iotdb.calc.execution.operator.source.relational.aggregation;

import org.apache.iotdb.calc.execution.aggregation.CompressedColumnAggregationUtils;
import org.apache.iotdb.calc.i18n.CalcMessages;

import org.apache.tsfile.block.column.Column;
import org.apache.tsfile.block.column.ColumnBuilder;
import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.file.metadata.statistics.BinaryStatistics;
import org.apache.tsfile.file.metadata.statistics.Statistics;
import org.apache.tsfile.utils.Binary;
import org.apache.tsfile.utils.RamUsageEstimator;
import org.apache.tsfile.utils.TsPrimitiveType;
import org.apache.tsfile.write.UnSupportedDataTypeException;

import java.nio.charset.StandardCharsets;

import static com.google.common.base.Preconditions.checkArgument;

public class MaxAccumulator implements TableAccumulator {
  private static final long INSTANCE_SIZE =
      RamUsageEstimator.shallowSizeOfInstance(MaxAccumulator.class);
  private final TSDataType seriesDataType;
  private final TsPrimitiveType maxResult;
  private boolean initResult;

  public MaxAccumulator(TSDataType seriesDataType) {
    this.seriesDataType = seriesDataType;
    this.maxResult = TsPrimitiveType.getByType(seriesDataType);
  }

  @Override
  public long getEstimatedSize() {
    return INSTANCE_SIZE;
  }

  @Override
  public TableAccumulator copy() {
    return new MaxAccumulator(seriesDataType);
  }

  @Override
  public void addInput(Column[] arguments, AggregationMask mask) {
    checkArgument(
        arguments.length == 1,
        CalcMessages.EXCEPTION_ARGUMENT_OF_MAX_SHOULD_BE_ONE_COLUMN_FC251F55);
    validateInputType();

    if (mask.isSelectAll()) {
      CompressedColumnAggregationUtils.forEachSelectedValue(arguments[0], this::updateValue);
    } else {
      CompressedColumnAggregationUtils.forEachSelectedValue(
          arguments[0],
          arguments[0].getPositionCount(),
          mask.getSelectedPositions(),
          mask.getSelectedPositionCount(),
          this::updateValue);
    }
  }

  @Override
  public void addIntermediate(Column argument) {
    for (int i = 0; i < argument.getPositionCount(); i++) {
      if (argument.isNull(i)) {
        continue;
      }

      switch (seriesDataType) {
        case INT32:
        case DATE:
          updateIntMaxValue(argument.getInt(i));
          break;
        case INT64:
        case TIMESTAMP:
          updateLongMaxValue(argument.getLong(i));
          break;
        case FLOAT:
          updateFloatMaxValue(argument.getFloat(i));
          break;
        case DOUBLE:
          updateDoubleMaxValue(argument.getDouble(i));
          break;
        case STRING:
        case TEXT:
        case BLOB:
          updateBinaryMaxValue(argument.getBinary(i));
          break;
        case BOOLEAN:
          updateBooleanMaxValue(argument.getBoolean(i));
          break;
        default:
          throw new UnSupportedDataTypeException(
              String.format(
                  CalcMessages.EXCEPTION_UNSUPPORTED_DATA_TYPE_MAX_AGGREGATION_ARG_CCB09C60,
                  seriesDataType));
      }
    }
  }

  @Override
  public void evaluateIntermediate(ColumnBuilder columnBuilder) {
    if (!initResult) {
      columnBuilder.appendNull();
      return;
    }

    switch (seriesDataType) {
      case INT32:
      case DATE:
        columnBuilder.writeInt(maxResult.getInt());
        break;
      case INT64:
      case TIMESTAMP:
        columnBuilder.writeLong(maxResult.getLong());
        break;
      case FLOAT:
        columnBuilder.writeFloat(maxResult.getFloat());
        break;
      case DOUBLE:
        columnBuilder.writeDouble(maxResult.getDouble());
        break;
      case STRING:
      case TEXT:
      case BLOB:
        columnBuilder.writeBinary(maxResult.getBinary());
        break;
      case BOOLEAN:
        columnBuilder.writeBoolean(maxResult.getBoolean());
        break;
      default:
        throw new UnSupportedDataTypeException(
            String.format(
                CalcMessages.EXCEPTION_UNSUPPORTED_DATA_TYPE_MAX_AGGREGATION_ARG_CCB09C60,
                seriesDataType));
    }
  }

  @Override
  public void evaluateFinal(ColumnBuilder columnBuilder) {
    if (!initResult) {
      columnBuilder.appendNull();
      return;
    }
    switch (seriesDataType) {
      case INT32:
      case DATE:
        columnBuilder.writeInt(maxResult.getInt());
        break;
      case INT64:
      case TIMESTAMP:
        columnBuilder.writeLong(maxResult.getLong());
        break;
      case FLOAT:
        columnBuilder.writeFloat(maxResult.getFloat());
        break;
      case DOUBLE:
        columnBuilder.writeDouble(maxResult.getDouble());
        break;
      case TEXT:
      case BLOB:
      case STRING:
        columnBuilder.writeBinary(maxResult.getBinary());
        break;
      case BOOLEAN:
        columnBuilder.writeBoolean(maxResult.getBoolean());
        break;
      default:
        throw new UnSupportedDataTypeException(
            String.format(
                CalcMessages.EXCEPTION_UNSUPPORTED_DATA_TYPE_MAX_AGGREGATION_ARG_CCB09C60,
                seriesDataType));
    }
  }

  @Override
  public boolean hasFinalResult() {
    return false;
  }

  @Override
  public void addStatistics(Statistics[] statistics) {
    if (statistics == null || statistics[0] == null) {
      return;
    }
    switch (seriesDataType) {
      case INT32:
      case DATE:
        updateIntMaxValue(((Number) statistics[0].getMaxValue()).intValue());
        break;
      case INT64:
      case TIMESTAMP:
        updateLongMaxValue(((Number) statistics[0].getMaxValue()).longValue());
        break;
      case FLOAT:
        updateFloatMaxValue(((Number) statistics[0].getMaxValue()).floatValue());
        break;
      case DOUBLE:
        updateDoubleMaxValue(((Number) statistics[0].getMaxValue()).doubleValue());
        break;
      case TEXT:
      case BLOB:
      case STRING:
        if (statistics[0] instanceof BinaryStatistics) {
          updateBinaryMaxValue((Binary) statistics[0].getMaxValue());
        } else {
          if (statistics[0].getMaxValue() instanceof Binary) {
            updateBinaryMaxValue((Binary) statistics[0].getMaxValue());
          } else {
            updateBinaryMaxValue(
                new Binary(String.valueOf(statistics[0].getMaxValue()), StandardCharsets.UTF_8));
          }
        }
        break;
      case BOOLEAN:
        updateBooleanMaxValue((boolean) statistics[0].getMaxValue());
        break;
      default:
        throw new UnSupportedDataTypeException(
            String.format(
                CalcMessages.EXCEPTION_UNSUPPORTED_DATA_TYPE_MAX_AGGREGATION_ARG_CCB09C60,
                seriesDataType));
    }
  }

  @Override
  public void reset() {
    initResult = false;
    this.maxResult.reset();
  }

  private void updateValue(Column column, int position, long repetitions) {
    switch (seriesDataType) {
      case INT32:
      case DATE:
        updateIntMaxValue(column.getInt(position));
        return;
      case INT64:
      case TIMESTAMP:
        updateLongMaxValue(column.getLong(position));
        return;
      case FLOAT:
        updateFloatMaxValue(column.getFloat(position));
        return;
      case DOUBLE:
        updateDoubleMaxValue(column.getDouble(position));
        return;
      case TEXT:
      case STRING:
      case BLOB:
        updateBinaryMaxValue(column.getBinary(position));
        return;
      case BOOLEAN:
        updateBooleanMaxValue(column.getBoolean(position));
        return;
      default:
        throw new UnSupportedDataTypeException(
            String.format(
                CalcMessages.EXCEPTION_UNSUPPORTED_DATA_TYPE_MAX_AGGREGATION_ARG_CCB09C60,
                seriesDataType));
    }
  }

  private void validateInputType() {
    switch (seriesDataType) {
      case INT32:
      case DATE:
      case INT64:
      case TIMESTAMP:
      case FLOAT:
      case DOUBLE:
      case TEXT:
      case STRING:
      case BLOB:
      case BOOLEAN:
        return;
      default:
        throw new UnSupportedDataTypeException(
            String.format(
                CalcMessages.EXCEPTION_UNSUPPORTED_DATA_TYPE_MAX_AGGREGATION_ARG_CCB09C60,
                seriesDataType));
    }
  }

  protected void updateIntMaxValue(int value) {
    if (!initResult || value > maxResult.getInt()) {
      initResult = true;
      maxResult.setInt(value);
    }
  }

  protected void updateLongMaxValue(long value) {
    if (!initResult || value > maxResult.getLong()) {
      initResult = true;
      maxResult.setLong(value);
    }
  }

  protected void updateFloatMaxValue(float value) {
    if (!initResult || value > maxResult.getFloat()) {
      initResult = true;
      maxResult.setFloat(value);
    }
  }

  protected void updateDoubleMaxValue(double value) {
    if (!initResult || value > maxResult.getDouble()) {
      initResult = true;
      maxResult.setDouble(value);
    }
  }

  protected void updateBinaryMaxValue(Binary value) {
    if (!initResult || value.compareTo(maxResult.getBinary()) > 0) {
      initResult = true;
      maxResult.setBinary(value);
    }
  }

  protected void updateBooleanMaxValue(boolean value) {
    if (!initResult || value) {
      initResult = true;
      maxResult.setBoolean(value);
    }
  }
}
