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
import org.apache.tsfile.block.column.ColumnBuilder;
import org.apache.tsfile.encoding.decoder.Decoder;
import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.file.header.PageHeader;
import org.apache.tsfile.file.metadata.statistics.Statistics;
import org.apache.tsfile.i18n.Messages;
import org.apache.tsfile.read.CompressedDomainReadConfig;
import org.apache.tsfile.read.common.BatchData;
import org.apache.tsfile.read.common.BatchDataFactory;
import org.apache.tsfile.read.common.TimeRange;
import org.apache.tsfile.read.common.block.TsBlock;
import org.apache.tsfile.read.common.block.TsBlockBuilder;
import org.apache.tsfile.read.common.block.column.SegmentedColumnBuilder;
import org.apache.tsfile.read.common.block.column.TimeColumnBuilder;
import org.apache.tsfile.read.filter.basic.EncodedColumnFilterUtils;
import org.apache.tsfile.read.filter.basic.Filter;
import org.apache.tsfile.read.filter.basic.ValueFilter;
import org.apache.tsfile.read.filter.factory.FilterFactory;
import org.apache.tsfile.read.reader.IPageReader;
import org.apache.tsfile.read.reader.series.PaginationController;
import org.apache.tsfile.read.telemetry.ColumnEncodingClassifier;
import org.apache.tsfile.read.telemetry.QueryExecutionTelemetry;
import org.apache.tsfile.utils.Binary;
import org.apache.tsfile.utils.BitMap;
import org.apache.tsfile.utils.ReadWriteForEncodingUtils;
import org.apache.tsfile.write.UnSupportedDataTypeException;

import java.io.IOException;
import java.io.Serializable;
import java.nio.ByteBuffer;
import java.util.Collections;
import java.util.List;
import java.util.Optional;
import java.util.function.LongConsumer;

import static org.apache.tsfile.read.reader.series.PaginationController.UNLIMITED_PAGINATION_CONTROLLER;
import static org.apache.tsfile.utils.Preconditions.checkArgument;

public class PageReader implements IPageReader {

  private final PageHeader pageHeader;

  private final TSDataType dataType;

  /** decoder for value column */
  private final Decoder valueDecoder;

  /** decoder for time column */
  private final Decoder timeDecoder;

  /** time column in memory */
  private ByteBuffer timeBuffer;

  /** value column in memory */
  private ByteBuffer valueBuffer;

  private Filter recordFilter;
  private PaginationController paginationController = UNLIMITED_PAGINATION_CONTROLLER;

  /** A list of deleted intervals. */
  private List<TimeRange> deleteIntervalList;

  private int deleteCursor = 0;

  // used for lazy decoding

  private LazyLoadPageData lazyLoadPageData;

  private QueryExecutionTelemetry queryTelemetry = QueryExecutionTelemetry.NONE;

  @Override
  public void setQueryExecutionTelemetry(QueryExecutionTelemetry queryTelemetry) {
    this.queryTelemetry = java.util.Objects.requireNonNull(queryTelemetry, "queryTelemetry");
  }

  public PageReader(
      ByteBuffer pageData, TSDataType dataType, Decoder valueDecoder, Decoder timeDecoder) {
    this(null, pageData, dataType, valueDecoder, timeDecoder, null);
  }

  public PageReader(
      PageHeader pageHeader,
      ByteBuffer pageData,
      TSDataType dataType,
      Decoder valueDecoder,
      Decoder timeDecoder) {
    this(pageHeader, pageData, dataType, valueDecoder, timeDecoder, null);
  }

  public PageReader(
      PageHeader pageHeader,
      ByteBuffer pageData,
      TSDataType dataType,
      Decoder valueDecoder,
      Decoder timeDecoder,
      Filter recordFilter) {
    this.dataType = dataType;
    this.valueDecoder = valueDecoder;
    this.timeDecoder = timeDecoder;
    this.recordFilter = recordFilter;
    this.pageHeader = pageHeader;
    splitDataToTimeStampAndValue(pageData);
  }

  public PageReader(
      PageHeader pageHeader,
      LazyLoadPageData lazyLoadPageData,
      TSDataType dataType,
      Decoder valueDecoder,
      Decoder timeDecoder,
      Filter recordFilter) {
    this.dataType = dataType;
    this.valueDecoder = valueDecoder;
    this.timeDecoder = timeDecoder;
    this.recordFilter = recordFilter;
    this.pageHeader = pageHeader;
    this.lazyLoadPageData = lazyLoadPageData;
  }

  /**
   * split pageContent into two stream: time and value
   *
   * @param pageData uncompressed bytes size of time column, time column, value column
   */
  private void splitDataToTimeStampAndValue(ByteBuffer pageData) {
    int timeBufferLength = ReadWriteForEncodingUtils.readUnsignedVarInt(pageData);

    timeBuffer = pageData.slice();
    timeBuffer.limit(timeBufferLength);

    valueBuffer = pageData.slice();
    valueBuffer.position(timeBufferLength);
  }

  /** Call this method before accessing data. */
  private void uncompressDataIfNecessary() throws IOException {
    if (lazyLoadPageData != null && (timeBuffer == null || valueBuffer == null)) {
      splitDataToTimeStampAndValue(lazyLoadPageData.uncompressPageData(pageHeader));
      lazyLoadPageData = null;
    }
  }

  /**
   * @return the returned BatchData may be empty, but never be null
   */
  @SuppressWarnings("squid:S3776") // Suppress high Cognitive Complexity warning
  @Override
  public BatchData getAllSatisfiedPageData(boolean ascending) throws IOException {
    uncompressDataIfNecessary();
    BatchData pageData = BatchDataFactory.createBatchData(dataType, ascending, false);
    boolean allSatisfy = recordFilter == null || recordFilter.allSatisfy(this);
    while (timeDecoder.hasNext(timeBuffer)) {
      long timestamp = timeDecoder.readLong(timeBuffer);
      switch (dataType) {
        case BOOLEAN:
          boolean aBoolean = valueDecoder.readBoolean(valueBuffer);
          if (!isDeleted(timestamp)
              && (allSatisfy || recordFilter.satisfyBoolean(timestamp, aBoolean))) {
            pageData.putBoolean(timestamp, aBoolean);
          }
          break;
        case INT32:
        case DATE:
          int anInt = valueDecoder.readInt(valueBuffer);
          if (!isDeleted(timestamp)
              && (allSatisfy || recordFilter.satisfyInteger(timestamp, anInt))) {
            pageData.putInt(timestamp, anInt);
          }
          break;
        case INT64:
        case TIMESTAMP:
          long aLong = valueDecoder.readLong(valueBuffer);
          if (!isDeleted(timestamp) && (allSatisfy || recordFilter.satisfyLong(timestamp, aLong))) {
            pageData.putLong(timestamp, aLong);
          }
          break;
        case FLOAT:
          float aFloat = valueDecoder.readFloat(valueBuffer);
          if (!isDeleted(timestamp)
              && (allSatisfy || recordFilter.satisfyFloat(timestamp, aFloat))) {
            pageData.putFloat(timestamp, aFloat);
          }
          break;
        case DOUBLE:
          double aDouble = valueDecoder.readDouble(valueBuffer);
          if (!isDeleted(timestamp)
              && (allSatisfy || recordFilter.satisfyDouble(timestamp, aDouble))) {
            pageData.putDouble(timestamp, aDouble);
          }
          break;
        case TEXT:
        case BLOB:
        case STRING:
        case OBJECT:
          Binary aBinary = valueDecoder.readBinary(valueBuffer);
          if (!isDeleted(timestamp)
              && (allSatisfy || recordFilter.satisfyBinary(timestamp, aBinary))) {
            pageData.putBinary(timestamp, aBinary);
          }
          break;
        default:
          throw new UnSupportedDataTypeException(String.valueOf(dataType));
      }
    }
    return pageData.flip();
  }

  @Override
  public TsBlock getAllSatisfiedData() throws IOException {
    return getAllSatisfiedData(null);
  }

  @Override
  public TsBlock getAllSatisfiedData(LongConsumer filterRowsRecorder) throws IOException {
    uncompressDataIfNecessary();
    TsBlockBuilder builder;
    int initialExpectedEntries = (int) pageHeader.getStatistics().getCount();
    if (paginationController.hasSetLimit()) {
      initialExpectedEntries =
          (int) Math.min(initialExpectedEntries, paginationController.getCurLimit());
    }
    builder = new TsBlockBuilder(initialExpectedEntries, Collections.singletonList(dataType));

    if (supportsDirectColumnDecode()) {
      builder.enableSegmentedColumnBuilder(0);
    }

    TimeColumnBuilder timeBuilder = builder.getTimeColumnBuilder();
    ColumnBuilder valueBuilder = builder.getColumnBuilder(0);
    long allFilteredRows = 0;
    boolean allSatisfy = recordFilter == null || recordFilter.allSatisfy(this);
    if (supportsDirectColumnDecode()) {
      allFilteredRows =
          writeDirectColumnSegments(
              builder, timeBuilder, (SegmentedColumnBuilder) valueBuilder, allSatisfy);
      if (filterRowsRecorder != null && allFilteredRows > 0) {
        filterRowsRecorder.accept(allFilteredRows);
      }
      return builder.build();
    }
    switch (dataType) {
      case BOOLEAN:
        while (timeDecoder.hasNext(timeBuffer)) {
          long timestamp = timeDecoder.readLong(timeBuffer);
          boolean aBoolean = valueDecoder.readBoolean(valueBuffer);
          if (isDeleted(timestamp)) {
            continue;
          }
          if (!allSatisfy && !recordFilter.satisfyBoolean(timestamp, aBoolean)) {
            allFilteredRows++;
            continue;
          }
          if (paginationController.hasCurOffset()) {
            paginationController.consumeOffset();
            continue;
          }
          if (paginationController.hasCurLimit()) {
            timeBuilder.writeLong(timestamp);
            valueBuilder.writeBoolean(aBoolean);
            builder.declarePosition();
            paginationController.consumeLimit();
          } else {
            break;
          }
        }
        break;
      case INT32:
      case DATE:
        while (timeDecoder.hasNext(timeBuffer)) {
          long timestamp = timeDecoder.readLong(timeBuffer);
          int anInt = valueDecoder.readInt(valueBuffer);
          if (isDeleted(timestamp)) {
            continue;
          }
          if (!allSatisfy && !recordFilter.satisfyInteger(timestamp, anInt)) {
            allFilteredRows++;
            continue;
          }
          if (paginationController.hasCurOffset()) {
            paginationController.consumeOffset();
            continue;
          }
          if (paginationController.hasCurLimit()) {
            timeBuilder.writeLong(timestamp);
            valueBuilder.writeInt(anInt);
            builder.declarePosition();
            paginationController.consumeLimit();
          } else {
            break;
          }
        }
        break;
      case INT64:
      case TIMESTAMP:
        while (timeDecoder.hasNext(timeBuffer)) {
          long timestamp = timeDecoder.readLong(timeBuffer);
          long aLong = valueDecoder.readLong(valueBuffer);
          if (isDeleted(timestamp)) {
            continue;
          }
          if (!allSatisfy && !recordFilter.satisfyLong(timestamp, aLong)) {
            allFilteredRows++;
            continue;
          }
          if (paginationController.hasCurOffset()) {
            paginationController.consumeOffset();
            continue;
          }
          if (paginationController.hasCurLimit()) {
            timeBuilder.writeLong(timestamp);
            valueBuilder.writeLong(aLong);
            builder.declarePosition();
            paginationController.consumeLimit();
          } else {
            break;
          }
        }
        break;
      case FLOAT:
        while (timeDecoder.hasNext(timeBuffer)) {
          long timestamp = timeDecoder.readLong(timeBuffer);
          float aFloat = valueDecoder.readFloat(valueBuffer);
          if (isDeleted(timestamp)) {
            continue;
          }
          if (!allSatisfy && !recordFilter.satisfyFloat(timestamp, aFloat)) {
            allFilteredRows++;
            continue;
          }
          if (paginationController.hasCurOffset()) {
            paginationController.consumeOffset();
            continue;
          }
          if (paginationController.hasCurLimit()) {
            timeBuilder.writeLong(timestamp);
            valueBuilder.writeFloat(aFloat);
            builder.declarePosition();
            paginationController.consumeLimit();
          } else {
            break;
          }
        }
        break;
      case DOUBLE:
        while (timeDecoder.hasNext(timeBuffer)) {
          long timestamp = timeDecoder.readLong(timeBuffer);
          double aDouble = valueDecoder.readDouble(valueBuffer);
          if (isDeleted(timestamp)) {
            continue;
          }
          if (!allSatisfy && !recordFilter.satisfyDouble(timestamp, aDouble)) {
            allFilteredRows++;
            continue;
          }
          if (paginationController.hasCurOffset()) {
            paginationController.consumeOffset();
            continue;
          }
          if (paginationController.hasCurLimit()) {
            timeBuilder.writeLong(timestamp);
            valueBuilder.writeDouble(aDouble);
            builder.declarePosition();
            paginationController.consumeLimit();
          } else {
            break;
          }
        }
        break;
      case TEXT:
      case BLOB:
      case STRING:
      case OBJECT:
        while (timeDecoder.hasNext(timeBuffer)) {
          long timestamp = timeDecoder.readLong(timeBuffer);
          Binary aBinary = valueDecoder.readBinary(valueBuffer);
          if (isDeleted(timestamp)) {
            continue;
          }
          if (!allSatisfy && !recordFilter.satisfyBinary(timestamp, aBinary)) {
            allFilteredRows++;
            continue;
          }
          if (paginationController.hasCurOffset()) {
            paginationController.consumeOffset();
            continue;
          }
          if (paginationController.hasCurLimit()) {
            timeBuilder.writeLong(timestamp);
            valueBuilder.writeBinary(aBinary);
            builder.declarePosition();
            paginationController.consumeLimit();
          } else {
            break;
          }
        }
        break;
      default:
        throw new UnSupportedDataTypeException(String.valueOf(dataType));
    }
    if (filterRowsRecorder != null && allFilteredRows > 0) {
      filterRowsRecorder.accept(allFilteredRows);
    }
    return builder.build();
  }

  private long writeDirectColumnSegments(
      TsBlockBuilder builder,
      TimeColumnBuilder timeBuilder,
      SegmentedColumnBuilder valueBuilder,
      boolean allSatisfy)
      throws IOException {
    long filteredRows = 0;
    while (timeDecoder.hasNext(timeBuffer)) {
      Column segment = readNextDirectColumn();
      BitMap encodedValueSelection = encodedValueSelection(segment, allSatisfy);
      int pendingStart = -1;
      int pendingLength = 0;
      for (int position = 0; position < segment.getPositionCount(); position++) {
        if (!timeDecoder.hasNext(timeBuffer)) {
          throw new IOException(
              Messages.format(
                  "error.read.page_value_count_exceeds_time_count",
                  segment.getPositionCount() - position));
        }
        long timestamp = timeDecoder.readLong(timeBuffer);
        boolean selected = !isDeleted(timestamp);
        if (selected
            && !allSatisfy
            && !(encodedValueSelection == null
                ? satisfies(timestamp, segment, position)
                : encodedValueSelection.isMarked(position))) {
          filteredRows++;
          selected = false;
        }
        if (selected && paginationController.hasCurOffset()) {
          paginationController.consumeOffset();
          selected = false;
        }
        if (selected && !paginationController.hasCurLimit()) {
          if (pendingLength > 0) {
            valueBuilder.appendRange(segment, pendingStart, pendingLength);
          }
          return filteredRows;
        }
        if (selected) {
          timeBuilder.writeLong(timestamp);
          builder.declarePosition();
          paginationController.consumeLimit();
          if (pendingLength == 0) {
            pendingStart = position;
          }
          pendingLength++;
        } else if (pendingLength > 0) {
          valueBuilder.appendRange(segment, pendingStart, pendingLength);
          pendingStart = -1;
          pendingLength = 0;
        }
      }
      if (pendingLength > 0) {
        valueBuilder.appendRange(segment, pendingStart, pendingLength);
      }
    }
    return filteredRows;
  }

  private boolean supportsDirectColumnDecode() {
    return CompressedDomainReadConfig.isCompressedDomainEnabled()
        && valueDecoder.supportsDirectColumnDecode();
  }

  private BitMap encodedValueSelection(Column segment, boolean allSatisfy) {
    if (allSatisfy || recordFilter == null) {
      return null;
    }
    boolean direct =
        recordFilter instanceof ValueFilter && EncodedColumnFilterUtils.isReusableEncoding(segment);
    for (String encoding : ColumnEncodingClassifier.encodedTypes(segment)) {
      queryTelemetry.recordOperatorMode(
          "scan-filter",
          "Filter",
          encoding,
          direct ? "DIRECT" : "SCALAR_FALLBACK",
          direct ? "" : "unsupported_page_filter",
          0,
          0);
    }
    if (!direct) {
      return null;
    }
    BitMap selection = new BitMap(segment.getPositionCount());
    selection.markAll();
    return EncodedColumnFilterUtils.satisfy(
        segment,
        selection,
        (column, position) -> recordFilter.satisfy(0, column.getObject(position)));
  }

  private Column readNextDirectColumn() throws IOException {
    int encodedStart = valueBuffer.position();
    long startNanos = System.nanoTime();
    Column result = valueDecoder.readColumn(valueBuffer, dataType);
    long elapsedNanos = System.nanoTime() - startNanos;
    if (queryTelemetry != QueryExecutionTelemetry.NONE
        && !ColumnEncodingClassifier.encodedTypes(result).isEmpty()) {
      queryTelemetry.recordLightweightDecode(valueBuffer.position() - encodedStart, elapsedNanos);
      queryTelemetry.recordCompColumnConstruction(result.getRetainedSizeInBytes(), elapsedNanos);
    }
    return result;
  }

  private boolean satisfies(long timestamp, Column column, int position) {
    switch (dataType) {
      case BOOLEAN:
        return recordFilter.satisfyBoolean(timestamp, column.getBoolean(position));
      case INT32:
      case DATE:
        return recordFilter.satisfyInteger(timestamp, column.getInt(position));
      case INT64:
      case TIMESTAMP:
        return recordFilter.satisfyLong(timestamp, column.getLong(position));
      case FLOAT:
        return recordFilter.satisfyFloat(timestamp, column.getFloat(position));
      case DOUBLE:
        return recordFilter.satisfyDouble(timestamp, column.getDouble(position));
      case TEXT:
      case BLOB:
      case STRING:
      case OBJECT:
        return recordFilter.satisfyBinary(timestamp, column.getBinary(position));
      default:
        throw new UnSupportedDataTypeException(String.valueOf(dataType));
    }
  }

  @Override
  public Statistics<? extends Serializable> getStatistics() {
    return pageHeader.getStatistics();
  }

  @Override
  public Statistics<? extends Serializable> getTimeStatistics() {
    return getStatistics();
  }

  @Override
  public Optional<Statistics<? extends Serializable>> getMeasurementStatistics(
      int measurementIndex) {
    checkArgument(
        measurementIndex == 0,
        "Non-aligned page only has one measurement, but measurementIndex is " + measurementIndex);
    return Optional.ofNullable(getStatistics());
  }

  @Override
  public boolean hasNullValue(int measurementIndex) {
    return false;
  }

  @Override
  public void addRecordFilter(Filter filter) {
    this.recordFilter = FilterFactory.and(recordFilter, filter);
  }

  @Override
  public void setLimitOffset(PaginationController paginationController) {
    this.paginationController = paginationController;
  }

  public void setDeleteIntervalList(List<TimeRange> list) {
    this.deleteIntervalList = list;
  }

  public List<TimeRange> getDeleteIntervalList() {
    return deleteIntervalList;
  }

  @Override
  public boolean isModified() {
    return pageHeader.isModified();
  }

  @Override
  public void setModified(boolean modified) {
    pageHeader.setModified(modified);
  }

  @Override
  public void initTsBlockBuilder(List<TSDataType> dataTypes) {
    // do nothing
  }

  protected boolean isDeleted(long timestamp) {
    while (deleteIntervalList != null && deleteCursor < deleteIntervalList.size()) {
      if (deleteIntervalList.get(deleteCursor).contains(timestamp)) {
        return true;
      } else if (deleteIntervalList.get(deleteCursor).getMax() < timestamp) {
        deleteCursor++;
      } else {
        return false;
      }
    }
    return false;
  }
}
