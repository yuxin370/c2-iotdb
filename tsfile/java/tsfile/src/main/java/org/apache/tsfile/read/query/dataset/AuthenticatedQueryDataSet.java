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

package org.apache.tsfile.read.query.dataset;

import org.apache.tsfile.block.column.Column;
import org.apache.tsfile.block.column.ColumnBuilder;
import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.read.common.Path;
import org.apache.tsfile.read.common.RowRecord;
import org.apache.tsfile.read.common.type.Type;
import org.apache.tsfile.read.common.type.TypeFactory;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Streams rows from compressed column batches committed after every selected page authenticates.
 */
public final class AuthenticatedQueryDataSet extends QueryDataSet {

  private final List<CommittedBatch> committedBatches;
  private final boolean ascending;
  private final long preAppliedOffset;
  private int batchIndex;
  private int positionInBatch;

  public AuthenticatedQueryDataSet(
      List<Path> paths, List<TSDataType> dataTypes, List<CommittedBatch> committedBatches) {
    this(paths, dataTypes, committedBatches, false);
  }

  public AuthenticatedQueryDataSet(
      List<Path> paths,
      List<TSDataType> dataTypes,
      List<CommittedBatch> committedBatches,
      boolean materialize) {
    this(paths, dataTypes, committedBatches, materialize, true, 0);
  }

  public AuthenticatedQueryDataSet(
      List<Path> paths,
      List<TSDataType> dataTypes,
      List<CommittedBatch> committedBatches,
      boolean materialize,
      boolean ascending) {
    this(paths, dataTypes, committedBatches, materialize, ascending, 0);
  }

  public AuthenticatedQueryDataSet(
      List<Path> paths,
      List<TSDataType> dataTypes,
      List<CommittedBatch> committedBatches,
      boolean materialize,
      boolean ascending,
      long preAppliedOffset) {
    super(paths, dataTypes, ascending);
    if (committedBatches == null || preAppliedOffset < 0) {
      throw new IllegalArgumentException();
    }
    List<CommittedBatch> batches = new ArrayList<>(committedBatches.size());
    for (CommittedBatch batch : committedBatches) {
      batches.add(materialize ? materialize(batch, dataTypes) : batch);
    }
    this.committedBatches = Collections.unmodifiableList(batches);
    this.ascending = ascending;
    this.preAppliedOffset = preAppliedOffset;
    batchIndex = ascending ? 0 : batches.size() - 1;
    positionInBatch = initialPosition();
  }

  @Override
  public boolean hasNextWithoutConstraint() {
    advanceToNextPublishedRow();
    return batchIndex >= 0 && batchIndex < committedBatches.size();
  }

  @Override
  public RowRecord nextWithoutConstraint() {
    if (!hasNextWithoutConstraint()) {
      throw new IllegalStateException();
    }
    CommittedBatch batch = committedBatches.get(batchIndex);
    RowRecord row = new RowRecord(batch.timeColumn.getLong(positionInBatch));
    for (int columnIndex = 0; columnIndex < batch.valueColumns.size(); columnIndex++) {
      Column value = batch.valueColumns.get(columnIndex);
      if (value.isNull(positionInBatch)) {
        row.addField(null);
      } else {
        row.addField(value.getObject(positionInBatch), dataTypes.get(columnIndex));
      }
    }
    positionInBatch += ascending ? 1 : -1;
    return row;
  }

  private void advanceToNextPublishedRow() {
    while (batchIndex >= 0 && batchIndex < committedBatches.size()) {
      CommittedBatch batch = committedBatches.get(batchIndex);
      while (positionInBatch >= 0
          && positionInBatch < batch.getPositionCount()
          && batch.isAllProjectedValuesNull(positionInBatch)) {
        positionInBatch += ascending ? 1 : -1;
      }
      if (positionInBatch >= 0 && positionInBatch < batch.getPositionCount()) {
        return;
      }
      batchIndex += ascending ? 1 : -1;
      positionInBatch = initialPosition();
    }
  }

  private int initialPosition() {
    if (ascending || batchIndex < 0 || batchIndex >= committedBatches.size()) {
      return 0;
    }
    return committedBatches.get(batchIndex).getPositionCount() - 1;
  }

  /** Returns authenticated compressed batches for engine-side column aggregation. */
  public List<CommittedBatch> getCommittedBatches() {
    return committedBatches;
  }

  public long getPreAppliedOffset() {
    return preAppliedOffset;
  }

  public static CommittedBatch committedBatch(Column timeColumn, List<Column> valueColumns) {
    return new CommittedBatch(timeColumn, valueColumns);
  }

  static CommittedBatch materialize(CommittedBatch batch, List<TSDataType> dataTypes) {
    if (dataTypes == null || dataTypes.size() != batch.valueColumns.size()) {
      throw new IllegalArgumentException();
    }
    Column time = materializeColumn(batch.timeColumn, TSDataType.TIMESTAMP);
    List<Column> values = new ArrayList<>(batch.valueColumns.size());
    for (int index = 0; index < batch.valueColumns.size(); index++) {
      values.add(materializeColumn(batch.valueColumns.get(index), dataTypes.get(index)));
    }
    return new CommittedBatch(time, values);
  }

  private static Column materializeColumn(Column source, TSDataType dataType) {
    Type type = TypeFactory.getType(dataType);
    ColumnBuilder builder = type.createColumnBuilder(source.getPositionCount());
    for (int position = 0; position < source.getPositionCount(); position++) {
      if (source.isNull(position)) {
        builder.appendNull();
      } else {
        type.writeObject(builder, source.getObject(position));
      }
    }
    return builder.build();
  }

  /**
   * Immutable authenticated page result that preserves the encoding-aware Column representation.
   */
  public static final class CommittedBatch {
    private final Column timeColumn;
    private final List<Column> valueColumns;

    private CommittedBatch(Column timeColumn, List<Column> valueColumns) {
      if (timeColumn == null || valueColumns == null || valueColumns.isEmpty()) {
        throw new IllegalArgumentException();
      }
      for (Column valueColumn : valueColumns) {
        if (valueColumn == null
            || valueColumn.getPositionCount() != timeColumn.getPositionCount()) {
          throw new IllegalArgumentException();
        }
      }
      this.timeColumn = timeColumn;
      this.valueColumns = Collections.unmodifiableList(new ArrayList<>(valueColumns));
    }

    public int getPositionCount() {
      return timeColumn.getPositionCount();
    }

    public long getFirstTimestamp() {
      return getPositionCount() == 0 ? Long.MAX_VALUE : timeColumn.getLong(0);
    }

    public Column getTimeColumn() {
      return timeColumn;
    }

    public List<Column> getValueColumns() {
      return valueColumns;
    }

    private boolean isAllProjectedValuesNull(int position) {
      for (Column valueColumn : valueColumns) {
        if (!valueColumn.isNull(position)) {
          return false;
        }
      }
      return true;
    }
  }
}
