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

package org.apache.tsfile.read.query.executor;

import org.apache.tsfile.block.column.Column;
import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.read.common.Field;
import org.apache.tsfile.read.common.RowRecord;
import org.apache.tsfile.read.common.block.column.DeltaEncodedColumn;
import org.apache.tsfile.read.common.block.column.DictionaryColumn;
import org.apache.tsfile.read.common.block.column.RunLengthEncodedColumn;
import org.apache.tsfile.read.common.block.column.SegmentedColumn;
import org.apache.tsfile.read.query.dataset.AuthenticatedQueryDataSet;
import org.apache.tsfile.read.query.dataset.QueryDataSet;
import org.apache.tsfile.utils.Binary;

import java.io.IOException;
import java.util.List;
import java.util.Optional;

/** Executes scalar aggregation inside the TsFile query layer, after reader authentication. */
public final class TsFileAggregationExecutor {

  private TsFileAggregationExecutor() {}

  public static TsFileAggregationResult execute(QueryDataSet dataSet, TsFileAggregation aggregation)
      throws IOException {
    return execute(dataSet, aggregation, null);
  }

  /**
   * Executes an aggregation with an optional public schema type for a physically empty series. The
   * declared type is checked against file metadata whenever the file contains a value chunk.
   */
  public static TsFileAggregationResult execute(
      QueryDataSet dataSet, TsFileAggregation aggregation, TSDataType declaredDataType)
      throws IOException {
    if (dataSet == null
        || aggregation == null
        || dataSet.getDataTypes() == null
        || dataSet.getDataTypes().size() > 1) {
      throw new IllegalArgumentException("single-series aggregation is required");
    }
    List<TSDataType> dataTypes = dataSet.getDataTypes();
    TSDataType observedDataType = dataTypes.isEmpty() ? null : dataTypes.get(0);
    if (observedDataType != null
        && declaredDataType != null
        && observedDataType != declaredDataType) {
      throw new IllegalArgumentException("declared aggregation type does not match file metadata");
    }
    TSDataType dataType = observedDataType == null ? declaredDataType : observedDataType;
    if (dataType == null) {
      throw new IllegalArgumentException("aggregation input type is unavailable");
    }
    if ((aggregation == TsFileAggregation.SUM || aggregation == TsFileAggregation.AVG)
        && !isNumeric(dataType)) {
      throw new IllegalArgumentException("SUM and AVG require a numeric series");
    }

    Accumulator accumulator = new Accumulator(aggregation, dataType);
    if (dataSet instanceof AuthenticatedQueryDataSet) {
      AuthenticatedQueryDataSet encodedDataSet = (AuthenticatedQueryDataSet) dataSet;
      for (AuthenticatedQueryDataSet.CommittedBatch batch : encodedDataSet.getCommittedBatches()) {
        if (batch.getValueColumns().size() != 1) {
          throw new IllegalArgumentException("single-series aggregation is required");
        }
        accumulate(batch.getValueColumns().get(0), accumulator);
      }
    } else {
      while (dataSet.hasNext()) {
        RowRecord row = dataSet.next();
        Field field = row.getFields().get(0);
        if (field != null && field.getDataType() != null) {
          accumulator.add(field);
        }
      }
    }
    return accumulator.result();
  }

  private static void accumulate(Column column, Accumulator accumulator) {
    if (column instanceof SegmentedColumn) {
      SegmentedColumn segmented = (SegmentedColumn) column;
      for (int index = 0; index < segmented.getSegmentCount(); index++) {
        accumulate(segmented.getSegment(index), accumulator);
      }
      return;
    }
    if (column instanceof RunLengthEncodedColumn) {
      Column value = ((RunLengthEncodedColumn) column).getValue();
      if (!value.isNull(0)) {
        accumulator.add(value, 0, column.getPositionCount());
      }
      return;
    }
    if (column instanceof DictionaryColumn) {
      accumulateDictionary((DictionaryColumn) column, accumulator);
      return;
    }
    if (column instanceof DeltaEncodedColumn
        && (accumulator.aggregation == TsFileAggregation.COUNT
            || accumulator.aggregation == TsFileAggregation.SUM
            || accumulator.aggregation == TsFileAggregation.AVG)) {
      Optional<DeltaEncodedColumn.SumSummary> summary =
          ((DeltaEncodedColumn) column).getSumSummary();
      if (summary.isPresent()) {
        accumulator.add(summary.get());
        return;
      }
    }
    for (int position = 0; position < column.getPositionCount(); position++) {
      if (!column.isNull(position)) {
        accumulator.add(column, position, 1);
      }
    }
  }

  private static void accumulateDictionary(DictionaryColumn column, Accumulator accumulator) {
    Column dictionary = column.getDictionary();
    long[] repetitions = new long[dictionary.getPositionCount()];
    for (int position = 0; position < column.getPositionCount(); position++) {
      repetitions[column.getId(position)]++;
    }
    for (int id = 0; id < repetitions.length; id++) {
      if (repetitions[id] > 0 && !dictionary.isNull(id)) {
        accumulator.add(dictionary, id, repetitions[id]);
      }
    }
  }

  private static boolean isNumeric(TSDataType dataType) {
    return dataType == TSDataType.INT32
        || dataType == TSDataType.INT64
        || dataType == TSDataType.FLOAT
        || dataType == TSDataType.DOUBLE
        || dataType == TSDataType.DATE
        || dataType == TSDataType.TIMESTAMP;
  }

  private static double numericValue(Field field, TSDataType dataType) {
    switch (dataType) {
      case INT32:
      case DATE:
        return field.getIntV();
      case INT64:
      case TIMESTAMP:
        return field.getLongV();
      case FLOAT:
        return field.getFloatV();
      case DOUBLE:
        return field.getDoubleV();
      default:
        throw new IllegalArgumentException("numeric series required");
    }
  }

  private static double numericValue(Column column, int position, TSDataType dataType) {
    switch (dataType) {
      case INT32:
      case DATE:
        return column.getInt(position);
      case INT64:
      case TIMESTAMP:
        return column.getLong(position);
      case FLOAT:
        return column.getFloat(position);
      case DOUBLE:
        return column.getDouble(position);
      default:
        throw new IllegalArgumentException("numeric series required");
    }
  }

  private static Object value(Field field, TSDataType dataType) {
    switch (dataType) {
      case INT32:
      case DATE:
        return field.getIntV();
      case INT64:
      case TIMESTAMP:
        return field.getLongV();
      case FLOAT:
        return field.getFloatV();
      case DOUBLE:
        return field.getDoubleV();
      case BOOLEAN:
        return field.getBoolV();
      case TEXT:
      case STRING:
      case BLOB:
        return field.getBinaryV();
      default:
        throw new IllegalArgumentException("unsupported aggregate data type: " + dataType);
    }
  }

  private static Object value(Column column, int position, TSDataType dataType) {
    switch (dataType) {
      case INT32:
      case DATE:
        return column.getInt(position);
      case INT64:
      case TIMESTAMP:
        return column.getLong(position);
      case FLOAT:
        return column.getFloat(position);
      case DOUBLE:
        return column.getDouble(position);
      case BOOLEAN:
        return column.getBoolean(position);
      case TEXT:
      case STRING:
      case BLOB:
        return column.getBinary(position);
      default:
        throw new IllegalArgumentException("unsupported aggregate data type: " + dataType);
    }
  }

  @SuppressWarnings("unchecked")
  private static int compare(Object left, Object right, TSDataType dataType) {
    if (dataType == TSDataType.TEXT
        || dataType == TSDataType.STRING
        || dataType == TSDataType.BLOB) {
      return ((Binary) left).compareTo((Binary) right);
    }
    return ((Comparable<Object>) left).compareTo(right);
  }

  private static final class Accumulator {
    private final TsFileAggregation aggregation;
    private final TSDataType dataType;
    private long count;
    private double sum;
    private Object extreme;

    private Accumulator(TsFileAggregation aggregation, TSDataType dataType) {
      this.aggregation = aggregation;
      this.dataType = dataType;
    }

    private void add(DeltaEncodedColumn.SumSummary summary) {
      count = Math.addExact(count, summary.getCount());
      if (aggregation == TsFileAggregation.SUM || aggregation == TsFileAggregation.AVG) {
        sum += summary.getSum();
      }
    }

    private void add(Field field) {
      count = Math.addExact(count, 1);
      if (aggregation == TsFileAggregation.SUM || aggregation == TsFileAggregation.AVG) {
        sum += numericValue(field, dataType);
      } else if (aggregation == TsFileAggregation.MIN || aggregation == TsFileAggregation.MAX) {
        updateExtreme(value(field, dataType));
      }
    }

    private void add(Column column, int position, long repetitions) {
      if (repetitions <= 0) {
        return;
      }
      count = Math.addExact(count, repetitions);
      if (aggregation == TsFileAggregation.SUM || aggregation == TsFileAggregation.AVG) {
        sum += numericValue(column, position, dataType) * repetitions;
      } else if (aggregation == TsFileAggregation.MIN || aggregation == TsFileAggregation.MAX) {
        updateExtreme(value(column, position, dataType));
      }
    }

    private void updateExtreme(Object candidate) {
      if (extreme == null
          || (aggregation == TsFileAggregation.MIN
              ? compare(candidate, extreme, dataType) < 0
              : compare(candidate, extreme, dataType) > 0)) {
        extreme = candidate;
      }
    }

    private TsFileAggregationResult result() {
      Object value;
      switch (aggregation) {
        case COUNT:
          value = count;
          break;
        case SUM:
          value = sum;
          break;
        case AVG:
          value = count == 0 ? null : sum / count;
          break;
        case MIN:
        case MAX:
          value = extreme;
          break;
        default:
          throw new IllegalStateException();
      }
      return new TsFileAggregationResult(aggregation, dataType, count, value);
    }
  }
}
