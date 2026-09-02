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
import org.apache.tsfile.block.column.ColumnBuilder;
import org.apache.tsfile.block.column.ColumnBuilderStatus;
import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.i18n.Messages;
import org.apache.tsfile.utils.Binary;
import org.apache.tsfile.utils.RamUsageEstimator;
import org.apache.tsfile.utils.TsPrimitiveType;

import java.util.ArrayList;
import java.util.List;

import static java.lang.Math.max;
import static java.lang.Math.min;
import static java.util.Objects.requireNonNull;
import static org.apache.tsfile.read.common.block.column.ColumnUtil.calculateBlockResetSize;
import static org.apache.tsfile.read.common.block.column.ColumnUtil.checkArrayRange;
import static org.apache.tsfile.read.common.block.column.ColumnUtil.checkValidPosition;
import static org.apache.tsfile.read.common.block.column.ColumnUtil.checkValidRegion;

/** A column builder that can append encoded segments without materializing their values. */
public final class SegmentedColumnBuilder implements ColumnBuilder {

  private static final int INSTANCE_SIZE =
      (int) RamUsageEstimator.shallowSizeOfInstance(SegmentedColumnBuilder.class);

  private final ColumnBuilderStatus columnBuilderStatus;
  private final TSDataType dataType;
  private final int initialEntryCount;
  private final List<Column> completedSegments = new ArrayList<>();

  private ColumnBuilder currentBuilder;
  private int completedPositionCount;
  private Column pendingRangeSource;
  private int pendingRangeOffset;
  private int pendingRangeLength;

  public SegmentedColumnBuilder(
      ColumnBuilderStatus columnBuilderStatus, int expectedEntries, TSDataType dataType) {
    this.columnBuilderStatus = columnBuilderStatus;
    this.dataType = requireNonNull(dataType, "dataType is null");
    this.initialEntryCount = max(expectedEntries, 1);
    this.currentBuilder = createValueBuilder(initialEntryCount);
  }

  /** Appends a segment while preserving its current encoding. */
  public SegmentedColumnBuilder appendSegment(Column segment) {
    flushPendingRange();
    return appendSegmentNow(segment);
  }

  private SegmentedColumnBuilder appendSegmentNow(Column segment) {
    if (segment.getPositionCount() == 0) {
      return this;
    }
    if (!SegmentedColumn.isStorageCompatible(dataType, segment.getDataType())) {
      throw new IllegalArgumentException(
          Messages.format(
              "error.read.segmented_col_type_mismatch", segment.getDataType(), dataType));
    }
    if (segment instanceof SegmentedColumn) {
      SegmentedColumn segmentedColumn = (SegmentedColumn) segment;
      for (int i = 0; i < segmentedColumn.getSegmentCount(); i++) {
        appendSegment(segmentedColumn.getSegment(i));
      }
      return this;
    }
    if (segment.getPositionCount() == 1
        && !(segment instanceof RunLengthEncodedColumn)
        && !(segment instanceof NullColumn)) {
      appendScalarPosition(segment, 0);
      return this;
    }
    flushCurrentBuilder();
    appendFlattenedSegment(segment);
    return this;
  }

  /** Appends a continuous source range while preserving the source encoding. */
  public SegmentedColumnBuilder appendRange(Column source, int offset, int length) {
    checkValidRegion(source.getPositionCount(), offset, length);
    if (length == 0) {
      return this;
    }
    if (shouldPreserveEncoding(source)) {
      if (pendingRangeSource == source && offset == pendingRangeOffset + pendingRangeLength) {
        pendingRangeLength = Math.addExact(pendingRangeLength, length);
        return this;
      }
      flushPendingRange();
      flushCurrentBuilder();
      pendingRangeSource = source;
      pendingRangeOffset = offset;
      pendingRangeLength = length;
      return this;
    }
    flushPendingRange();
    Column region =
        offset == 0 && length == source.getPositionCount()
            ? source
            : source.getRegion(offset, length);
    return appendSegmentNow(region);
  }

  /** Appends a logical run represented by one physical value. */
  public SegmentedColumnBuilder appendRepeatedValue(Column value, int count) {
    if (count < 0) {
      throw new IllegalArgumentException(Messages.get("error.read.col_position_count_negative"));
    }
    if (count == 0) {
      return this;
    }
    return appendSegment(new RunLengthEncodedColumn(value, count));
  }

  /** Appends a null run without allocating one null flag per logical position. */
  public SegmentedColumnBuilder appendNulls(int count) {
    if (count < 0) {
      throw new IllegalArgumentException(Messages.get("error.read.col_position_count_negative"));
    }
    if (count == 0) {
      return this;
    }
    return appendSegment(NullColumn.create(dataType, count));
  }

  /**
   * @deprecated Use {@link #appendNulls(int)}.
   */
  @Deprecated
  public SegmentedColumnBuilder appendNullSegment(int count) {
    return appendNulls(count);
  }

  /**
   * Appends selected source positions while retaining a region or dictionary view when possible.
   */
  public SegmentedColumnBuilder appendPositions(
      Column source, int[] positions, int offset, int length) {
    checkArrayRange(positions, offset, length);
    if (length == 0) {
      return this;
    }
    for (int i = 0; i < length; i++) {
      checkValidPosition(positions[offset + i], source.getPositionCount());
    }
    boolean contiguous = true;
    for (int i = 1; i < length; i++) {
      if (positions[offset + i] != positions[offset] + i) {
        contiguous = false;
        break;
      }
    }
    if (contiguous) {
      return appendRange(source, positions[offset], length);
    }
    flushPendingRange();
    if (!shouldPreserveEncoding(source)) {
      for (int i = 0; i < length; i++) {
        appendScalarPosition(source, positions[offset + i]);
      }
      return this;
    }
    return appendSegment(source.getPositions(positions, offset, length));
  }

  @Override
  public int getPositionCount() {
    return completedPositionCount + currentBuilder.getPositionCount() + pendingRangeLength;
  }

  @Override
  public ColumnBuilder writeBoolean(boolean value) {
    flushPendingRange();
    currentBuilder.writeBoolean(value);
    return this;
  }

  @Override
  public ColumnBuilder writeInt(int value) {
    flushPendingRange();
    currentBuilder.writeInt(value);
    return this;
  }

  @Override
  public ColumnBuilder writeLong(long value) {
    flushPendingRange();
    currentBuilder.writeLong(value);
    return this;
  }

  @Override
  public ColumnBuilder writeFloat(float value) {
    flushPendingRange();
    currentBuilder.writeFloat(value);
    return this;
  }

  @Override
  public ColumnBuilder writeDouble(double value) {
    flushPendingRange();
    currentBuilder.writeDouble(value);
    return this;
  }

  @Override
  public ColumnBuilder writeBinary(Binary value) {
    flushPendingRange();
    currentBuilder.writeBinary(value);
    return this;
  }

  @Override
  public ColumnBuilder writeTsPrimitiveType(TsPrimitiveType value) {
    flushPendingRange();
    currentBuilder.writeTsPrimitiveType(value);
    return this;
  }

  @Override
  public ColumnBuilder writeObject(Object value) {
    flushPendingRange();
    currentBuilder.writeObject(value);
    return this;
  }

  @Override
  public ColumnBuilder write(Column column, int index) {
    flushPendingRange();
    currentBuilder.write(column, index);
    return this;
  }

  @Override
  public ColumnBuilder appendNull() {
    flushPendingRange();
    currentBuilder.appendNull();
    return this;
  }

  @Override
  public Column build() {
    List<Column> resultSegments = new ArrayList<>(completedSegments);
    if (pendingRangeLength > 0) {
      resultSegments.add(pendingRange());
    }
    if (currentBuilder.getPositionCount() > 0) {
      resultSegments.add(currentBuilder.build());
    }
    if (resultSegments.isEmpty()) {
      return NullColumn.create(dataType, 0);
    }
    if (resultSegments.size() == 1) {
      return resultSegments.get(0);
    }
    return new SegmentedColumn(dataType, resultSegments.toArray(new Column[0]));
  }

  @Override
  public TSDataType getDataType() {
    return dataType;
  }

  @Override
  public long getRetainedSizeInBytes() {
    long retainedSize = INSTANCE_SIZE + currentBuilder.getRetainedSizeInBytes();
    for (Column segment : completedSegments) {
      retainedSize += segment.getRetainedSizeInBytes();
    }
    if (pendingRangeSource != null) {
      retainedSize += pendingRangeSource.getRetainedSizeInBytes();
    }
    if (columnBuilderStatus != null) {
      retainedSize += ColumnBuilderStatus.INSTANCE_SIZE;
    }
    return retainedSize;
  }

  @Override
  public ColumnBuilder newColumnBuilderLike(ColumnBuilderStatus columnBuilderStatus) {
    return new SegmentedColumnBuilder(
        columnBuilderStatus, calculateBlockResetSize(getPositionCount()), dataType);
  }

  private void flushCurrentBuilder() {
    if (currentBuilder.getPositionCount() == 0) {
      return;
    }
    Column segment = currentBuilder.build();
    completedSegments.add(segment);
    completedPositionCount += segment.getPositionCount();
    currentBuilder = createValueBuilder(initialEntryCount);
  }

  private void flushPendingRange() {
    if (pendingRangeLength == 0) {
      return;
    }
    Column range = pendingRange();
    pendingRangeSource = null;
    pendingRangeOffset = 0;
    pendingRangeLength = 0;
    appendFlattenedSegment(range);
  }

  private Column pendingRange() {
    return pendingRangeOffset == 0 && pendingRangeLength == pendingRangeSource.getPositionCount()
        ? pendingRangeSource
        : pendingRangeSource.getRegion(pendingRangeOffset, pendingRangeLength);
  }

  private void appendFlattenedSegment(Column segment) {
    if (segment instanceof SegmentedColumn) {
      SegmentedColumn segmentedColumn = (SegmentedColumn) segment;
      for (int i = 0; i < segmentedColumn.getSegmentCount(); i++) {
        appendFlattenedSegment(segmentedColumn.getSegment(i));
      }
      return;
    }
    if (tryCoalesceWithPreviousSegment(segment)) {
      return;
    }
    completedSegments.add(segment);
    completedPositionCount += segment.getPositionCount();
    if (columnBuilderStatus != null) {
      columnBuilderStatus.addBytes((int) min(Integer.MAX_VALUE, segment.getSizeInBytes()));
    }
  }

  private boolean tryCoalesceWithPreviousSegment(Column segment) {
    if (completedSegments.isEmpty()) {
      return false;
    }
    int previousIndex = completedSegments.size() - 1;
    Column previous = completedSegments.get(previousIndex);
    Column coalesced = null;
    if (previous instanceof RunLengthEncodedColumn
        && segment instanceof RunLengthEncodedColumn
        && ((RunLengthEncodedColumn) previous).getValue()
            == ((RunLengthEncodedColumn) segment).getValue()) {
      coalesced =
          new RunLengthEncodedColumn(
              ((RunLengthEncodedColumn) previous).getValue(),
              previous.getPositionCount() + segment.getPositionCount());
    } else if (previous instanceof NullColumn && segment instanceof NullColumn) {
      coalesced =
          NullColumn.create(dataType, previous.getPositionCount() + segment.getPositionCount());
    }
    if (coalesced == null) {
      return false;
    }
    completedSegments.set(previousIndex, coalesced);
    completedPositionCount += segment.getPositionCount();
    return true;
  }

  private void appendScalarPosition(Column source, int position) {
    if (source.isNull(position)) {
      currentBuilder.appendNull();
    } else {
      currentBuilder.write(source, position);
    }
  }

  private boolean shouldPreserveEncoding(Column column) {
    return column instanceof RunLengthEncodedColumn
        || column instanceof DictionaryColumn
        || column instanceof DeltaEncodedColumn
        || column instanceof SegmentedColumn
        || column instanceof NullColumn;
  }

  private ColumnBuilder createValueBuilder(int expectedEntries) {
    switch (dataType) {
      case BOOLEAN:
        return new BooleanColumnBuilder(columnBuilderStatus, expectedEntries);
      case INT32:
        return new IntColumnBuilder(columnBuilderStatus, expectedEntries, TSDataType.INT32);
      case DATE:
        return new IntColumnBuilder(columnBuilderStatus, expectedEntries, TSDataType.DATE);
      case INT64:
      case TIMESTAMP:
        return new LongColumnBuilder(columnBuilderStatus, expectedEntries);
      case FLOAT:
        return new FloatColumnBuilder(columnBuilderStatus, expectedEntries);
      case DOUBLE:
        return new DoubleColumnBuilder(columnBuilderStatus, expectedEntries);
      case TEXT:
      case BLOB:
      case STRING:
      case OBJECT:
        return new BinaryColumnBuilder(columnBuilderStatus, expectedEntries);
      default:
        throw new IllegalArgumentException(
            Messages.format("error.read.column_factory_unsupported_type", dataType));
    }
  }
}
