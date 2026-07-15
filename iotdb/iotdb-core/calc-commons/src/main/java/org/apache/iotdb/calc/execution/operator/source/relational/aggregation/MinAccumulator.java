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

public class MinAccumulator implements TableAccumulator {
  private static final long INSTANCE_SIZE =
      RamUsageEstimator.shallowSizeOfInstance(MinAccumulator.class);
  private final TSDataType seriesDataType;
  private final TsPrimitiveType minResult;
  private boolean initResult;

  public MinAccumulator(TSDataType seriesDataType) {
    this.seriesDataType = seriesDataType;
    this.minResult = TsPrimitiveType.getByType(seriesDataType);
  }

  @Override
  public long getEstimatedSize() {
    return INSTANCE_SIZE;
  }

  @Override
  public TableAccumulator copy() {
    return new MinAccumulator(seriesDataType);
  }

  @Override
  public void addInput(Column[] arguments, AggregationMask mask) {
    checkArgument(
        arguments.length == 1,
        CalcMessages.EXCEPTION_ARGUMENT_OF_MIN_SHOULD_BE_ONE_COLUMN_F8AA1E88);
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
          updateIntMinValue(argument.getInt(i));
          break;
        case INT64:
        case TIMESTAMP:
          updateLongMinValue(argument.getLong(i));
          break;
        case FLOAT:
          updateFloatMinValue(argument.getFloat(i));
          break;
        case DOUBLE:
          updateDoubleMinValue(argument.getDouble(i));
          break;
        case STRING:
        case TEXT:
        case BLOB:
          updateBinaryMinValue(argument.getBinary(i));
          break;
        case BOOLEAN:
          updateBooleanMinValue(argument.getBoolean(i));
          break;
        default:
          throw new UnSupportedDataTypeException(
              String.format(
                  CalcMessages.EXCEPTION_UNSUPPORTED_DATA_TYPE_MIN_AGGREGATION_ARG_CB73B158,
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
        columnBuilder.writeInt(minResult.getInt());
        break;
      case INT64:
      case TIMESTAMP:
        columnBuilder.writeLong(minResult.getLong());
        break;
      case FLOAT:
        columnBuilder.writeFloat(minResult.getFloat());
        break;
      case DOUBLE:
        columnBuilder.writeDouble(minResult.getDouble());
        break;
      case STRING:
      case TEXT:
      case BLOB:
        columnBuilder.writeBinary(minResult.getBinary());
        break;
      case BOOLEAN:
        columnBuilder.writeBoolean(minResult.getBoolean());
        break;
      default:
        throw new UnSupportedDataTypeException(
            String.format(
                CalcMessages.EXCEPTION_UNSUPPORTED_DATA_TYPE_MIN_AGGREGATION_ARG_CB73B158,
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
        columnBuilder.writeInt(minResult.getInt());
        break;
      case INT64:
      case TIMESTAMP:
        columnBuilder.writeLong(minResult.getLong());
        break;
      case FLOAT:
        columnBuilder.writeFloat(minResult.getFloat());
        break;
      case DOUBLE:
        columnBuilder.writeDouble(minResult.getDouble());
        break;
      case TEXT:
      case BLOB:
      case STRING:
        columnBuilder.writeBinary(minResult.getBinary());
        break;
      case BOOLEAN:
        columnBuilder.writeBoolean(minResult.getBoolean());
        break;
      default:
        throw new UnSupportedDataTypeException(
            String.format(
                CalcMessages.EXCEPTION_UNSUPPORTED_DATA_TYPE_MIN_AGGREGATION_ARG_CB73B158,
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
        updateIntMinValue(((Number) statistics[0].getMinValue()).intValue());
        break;
      case INT64:
      case TIMESTAMP:
        updateLongMinValue(((Number) statistics[0].getMinValue()).longValue());
        break;
      case FLOAT:
        updateFloatMinValue(((Number) statistics[0].getMinValue()).floatValue());
        break;
      case DOUBLE:
        updateDoubleMinValue(((Number) statistics[0].getMinValue()).doubleValue());
        break;
      case TEXT:
      case BLOB:
      case STRING:
        if (statistics[0] instanceof BinaryStatistics) {
          updateBinaryMinValue((Binary) statistics[0].getMinValue());
        } else {
          if (statistics[0].getMinValue() instanceof Binary) {
            updateBinaryMinValue((Binary) statistics[0].getMinValue());
          } else {
            updateBinaryMinValue(
                new Binary(String.valueOf(statistics[0].getMinValue()), StandardCharsets.UTF_8));
          }
        }
        break;
      case BOOLEAN:
        updateBooleanMinValue((boolean) statistics[0].getMinValue());
        break;
      default:
        throw new UnSupportedDataTypeException(
            String.format(
                CalcMessages.EXCEPTION_UNSUPPORTED_DATA_TYPE_MIN_AGGREGATION_ARG_CB73B158,
                seriesDataType));
    }
  }

  @Override
  public void reset() {
    initResult = false;
    this.minResult.reset();
  }

  private void updateValue(Column column, int position, long repetitions) {
    switch (seriesDataType) {
      case INT32:
      case DATE:
        updateIntMinValue(column.getInt(position));
        return;
      case INT64:
      case TIMESTAMP:
        updateLongMinValue(column.getLong(position));
        return;
      case FLOAT:
        updateFloatMinValue(column.getFloat(position));
        return;
      case DOUBLE:
        updateDoubleMinValue(column.getDouble(position));
        return;
      case TEXT:
      case STRING:
      case BLOB:
        updateBinaryMinValue(column.getBinary(position));
        return;
      case BOOLEAN:
        updateBooleanMinValue(column.getBoolean(position));
        return;
      default:
        throw new UnSupportedDataTypeException(
            String.format(
                CalcMessages.EXCEPTION_UNSUPPORTED_DATA_TYPE_MIN_AGGREGATION_ARG_CB73B158,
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
                CalcMessages.EXCEPTION_UNSUPPORTED_DATA_TYPE_MIN_AGGREGATION_ARG_CB73B158,
                seriesDataType));
    }
  }

  protected void updateIntMinValue(int value) {
    if (!initResult || value < minResult.getInt()) {
      initResult = true;
      minResult.setInt(value);
    }
  }

  protected void updateLongMinValue(long value) {
    if (!initResult || value < minResult.getLong()) {
      initResult = true;
      minResult.setLong(value);
    }
  }

  protected void updateFloatMinValue(float value) {
    if (!initResult || value < minResult.getFloat()) {
      initResult = true;
      minResult.setFloat(value);
    }
  }

  protected void updateDoubleMinValue(double value) {
    if (!initResult || value < minResult.getDouble()) {
      initResult = true;
      minResult.setDouble(value);
    }
  }

  protected void updateBinaryMinValue(Binary value) {
    if (!initResult || value.compareTo(minResult.getBinary()) < 0) {
      initResult = true;
      minResult.setBinary(value);
    }
  }

  protected void updateBooleanMinValue(boolean value) {
    if (!initResult || !value) {
      initResult = true;
      minResult.setBoolean(value);
    }
  }
}
