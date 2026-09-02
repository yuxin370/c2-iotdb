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

package org.apache.tsfile.read.reader.page;

import org.apache.tsfile.block.column.Column;
import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.file.metadata.statistics.Statistics;
import org.apache.tsfile.read.common.BatchData;
import org.apache.tsfile.read.common.BatchDataFactory;
import org.apache.tsfile.read.common.block.TsBlock;
import org.apache.tsfile.read.common.block.TsBlockBuilder;
import org.apache.tsfile.read.common.block.TsBlockUtil;
import org.apache.tsfile.read.filter.basic.EncodedColumnFilterUtils;
import org.apache.tsfile.read.filter.basic.Filter;
import org.apache.tsfile.read.filter.factory.FilterFactory;
import org.apache.tsfile.read.reader.IPageReader;
import org.apache.tsfile.read.reader.series.PaginationController;
import org.apache.tsfile.read.telemetry.ColumnEncodingClassifier;
import org.apache.tsfile.read.telemetry.QueryExecutionTelemetry;
import org.apache.tsfile.utils.TsPrimitiveType;
import org.apache.tsfile.write.UnSupportedDataTypeException;

import java.io.IOException;
import java.io.Serializable;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.function.LongConsumer;

import static org.apache.tsfile.read.reader.series.PaginationController.UNLIMITED_PAGINATION_CONTROLLER;

/** Page-reader bridge for already authenticated compressed columns. */
public final class EncodedColumnPageReader implements IPageReader {

  private final TsBlock source;
  private final List<TSDataType> dataTypes;
  private final List<Statistics<? extends Serializable>> valueStatistics;
  private final Statistics<? extends Serializable> timeStatistics;
  private final boolean[] hasNull;
  private Filter recordFilter;
  private PaginationController paginationController = UNLIMITED_PAGINATION_CONTROLLER;
  private QueryExecutionTelemetry queryTelemetry = QueryExecutionTelemetry.NONE;
  private boolean modified;

  public EncodedColumnPageReader(Column timeColumn, Column valueColumn, TSDataType dataType) {
    this(timeColumn, Collections.singletonList(valueColumn), Collections.singletonList(dataType));
  }

  public EncodedColumnPageReader(
      Column timeColumn, List<Column> valueColumns, List<TSDataType> dataTypes) {
    if (timeColumn == null
        || valueColumns == null
        || dataTypes == null
        || valueColumns.isEmpty()
        || valueColumns.size() != dataTypes.size()) {
      throw new IllegalArgumentException("inconsistent encoded page columns");
    }
    for (int index = 0; index < valueColumns.size(); index++) {
      if (valueColumns.get(index) == null
          || dataTypes.get(index) == null
          || timeColumn.getPositionCount() != valueColumns.get(index).getPositionCount()) {
        throw new IllegalArgumentException("inconsistent encoded page columns");
      }
    }
    source = new TsBlock(timeColumn, valueColumns.toArray(new Column[0]));
    this.dataTypes = Collections.unmodifiableList(new ArrayList<>(dataTypes));
    timeStatistics = statistics(TSDataType.VECTOR, timeColumn, null);
    valueStatistics = new ArrayList<>(valueColumns.size());
    hasNull = new boolean[valueColumns.size()];
    for (int columnIndex = 0; columnIndex < valueColumns.size(); columnIndex++) {
      Column valueColumn = valueColumns.get(columnIndex);
      valueStatistics.add(statistics(dataTypes.get(columnIndex), timeColumn, valueColumn));
      for (int position = 0; position < valueColumn.getPositionCount(); position++) {
        hasNull[columnIndex] |= valueColumn.isNull(position);
      }
    }
  }

  @Override
  public BatchData getAllSatisfiedPageData(boolean ascending) throws IOException {
    TsBlock block = getAllSatisfiedData();
    return toBatchData(block, dataTypes, ascending);
  }

  static BatchData toBatchData(TsBlock block, List<TSDataType> dataTypes, boolean ascending) {
    BatchData result =
        BatchDataFactory.createBatchData(
            dataTypes.size() == 1 ? dataTypes.get(0) : TSDataType.VECTOR, ascending, false);
    for (int position = 0; position < block.getPositionCount(); position++) {
      writeBatchValue(result, block, position, dataTypes);
    }
    return result.flip();
  }

  @Override
  public TsBlock getAllSatisfiedData() throws IOException {
    return getAllSatisfiedData(null);
  }

  @Override
  public TsBlock getAllSatisfiedData(LongConsumer filterRowsRecorder) throws IOException {
    if (recordFilter == null) {
      return paginationController.applyTsBlock(source);
    }
    TsBlockBuilder builder = new TsBlockBuilder(dataTypes);
    Set<String> encodings = new java.util.LinkedHashSet<>();
    for (int columnIndex = 0; columnIndex < source.getValueColumnCount(); columnIndex++) {
      Set<String> columnEncodings =
          ColumnEncodingClassifier.encodedTypes(source.getColumn(columnIndex));
      encodings.addAll(columnEncodings);
      if (!columnEncodings.isEmpty()) {
        builder.enableSegmentedColumnBuilder(columnIndex);
      }
    }
    boolean direct = EncodedColumnFilterUtils.supportsEncodedValueFilter(recordFilter, source);
    for (String encoding : encodings) {
      queryTelemetry.recordOperatorMode(
          "authenticated-segment-page-filter",
          "Filter",
          encoding,
          direct ? "DIRECT" : "SCALAR_FALLBACK",
          direct ? "" : "unsupported_encoded_page_filter",
          0,
          0);
    }
    long startNanos = System.nanoTime();
    TsBlock result =
        TsBlockUtil.applyFilterAndLimitOffsetToTsBlock(
            source, builder, recordFilter, paginationController, filterRowsRecorder);
    queryTelemetry.recordCompressedOperatorTime(System.nanoTime() - startNanos);
    return result;
  }

  @Override
  public Statistics<? extends Serializable> getStatistics() {
    return valueStatistics.size() == 1 ? valueStatistics.get(0) : timeStatistics;
  }

  @Override
  public Statistics<? extends Serializable> getTimeStatistics() {
    return timeStatistics;
  }

  @Override
  public Optional<Statistics<? extends Serializable>> getMeasurementStatistics(
      int measurementIndex) {
    if (measurementIndex < 0 || measurementIndex >= valueStatistics.size()) {
      throw new IndexOutOfBoundsException();
    }
    return Optional.of(valueStatistics.get(measurementIndex));
  }

  @Override
  public boolean hasNullValue(int measurementIndex) {
    if (measurementIndex < 0 || measurementIndex >= hasNull.length) {
      throw new IndexOutOfBoundsException();
    }
    return hasNull[measurementIndex];
  }

  @Override
  public int getMeasurementCount() {
    return dataTypes.size();
  }

  @Override
  public void addRecordFilter(Filter filter) {
    recordFilter = FilterFactory.and(recordFilter, filter);
  }

  @Override
  public boolean isModified() {
    return modified;
  }

  @Override
  public void setModified(boolean modified) {
    this.modified = modified;
  }

  @Override
  public void initTsBlockBuilder(List<TSDataType> dataTypes) {
    // The bridge builds from verified columns and needs no decoder initialization.
  }

  @Override
  public void setLimitOffset(PaginationController paginationController) {
    this.paginationController = paginationController;
  }

  @Override
  public void setQueryExecutionTelemetry(QueryExecutionTelemetry queryTelemetry) {
    this.queryTelemetry = java.util.Objects.requireNonNull(queryTelemetry, "queryTelemetry");
  }

  @SuppressWarnings({"rawtypes", "unchecked"})
  private static Statistics<? extends Serializable> statistics(
      TSDataType type, Column timeColumn, Column valueColumn) {
    Statistics result = Statistics.getStatsByType(type);
    for (int position = 0; position < timeColumn.getPositionCount(); position++) {
      long time = timeColumn.getLong(position);
      if (valueColumn == null) {
        result.update(time);
      } else if (!valueColumn.isNull(position)) {
        update(result, type, time, valueColumn, position);
      }
    }
    return result;
  }

  @SuppressWarnings({"rawtypes", "unchecked"})
  private static void update(
      Statistics result, TSDataType type, long time, Column value, int position) {
    switch (type) {
      case BOOLEAN:
        result.update(time, value.getBoolean(position));
        return;
      case INT32:
      case DATE:
        result.update(time, value.getInt(position));
        return;
      case INT64:
      case TIMESTAMP:
        result.update(time, value.getLong(position));
        return;
      case FLOAT:
        result.update(time, value.getFloat(position));
        return;
      case DOUBLE:
        result.update(time, value.getDouble(position));
        return;
      case TEXT:
      case STRING:
      case BLOB:
      case OBJECT:
        result.update(time, value.getBinary(position));
        return;
      default:
        throw new UnSupportedDataTypeException(String.valueOf(type));
    }
  }

  private static void writeBatchValue(
      BatchData result, TsBlock block, int position, List<TSDataType> dataTypes) {
    long time = block.getTimeByIndex(position);
    if (dataTypes.size() > 1) {
      TsPrimitiveType[] values = new TsPrimitiveType[dataTypes.size()];
      for (int columnIndex = 0; columnIndex < values.length; columnIndex++) {
        Column column = block.getColumn(columnIndex);
        values[columnIndex] = column.isNull(position) ? null : column.getTsPrimitiveType(position);
      }
      result.putVector(time, values);
      return;
    }
    Column value = block.getColumn(0);
    if (value.isNull(position)) {
      throw new IllegalStateException("non-aligned encoded page contains a null value");
    }
    switch (dataTypes.get(0)) {
      case BOOLEAN:
        result.putBoolean(time, value.getBoolean(position));
        return;
      case INT32:
      case DATE:
        result.putInt(time, value.getInt(position));
        return;
      case INT64:
      case TIMESTAMP:
        result.putLong(time, value.getLong(position));
        return;
      case FLOAT:
        result.putFloat(time, value.getFloat(position));
        return;
      case DOUBLE:
        result.putDouble(time, value.getDouble(position));
        return;
      case TEXT:
      case STRING:
      case BLOB:
      case OBJECT:
        result.putBinary(time, value.getBinary(position));
        return;
      default:
        throw new UnSupportedDataTypeException(String.valueOf(dataTypes.get(0)));
    }
  }
}
