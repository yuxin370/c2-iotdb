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
import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.read.common.Path;
import org.apache.tsfile.read.common.RowRecord;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** Merges independently authenticated compressed series without converting them to row arrays. */
public final class AuthenticatedMergedQueryDataSet extends QueryDataSet {

  private final List<SeriesCursor> cursors;
  private final boolean ascending;

  public AuthenticatedMergedQueryDataSet(
      List<Path> paths,
      List<TSDataType> dataTypes,
      List<List<AuthenticatedQueryDataSet.CommittedBatch>> batchesBySeries,
      boolean materialize,
      boolean ascending) {
    super(paths, dataTypes, ascending);
    if (batchesBySeries == null || batchesBySeries.size() != paths.size()) {
      throw new IllegalArgumentException();
    }
    this.ascending = ascending;
    List<SeriesCursor> resolved = new ArrayList<>(paths.size());
    for (int index = 0; index < paths.size(); index++) {
      List<AuthenticatedQueryDataSet.CommittedBatch> batches =
          new ArrayList<>(batchesBySeries.get(index));
      batches.sort(
          java.util.Comparator.comparingLong(
              AuthenticatedQueryDataSet.CommittedBatch::getFirstTimestamp));
      if (materialize) {
        List<AuthenticatedQueryDataSet.CommittedBatch> materialized =
            new ArrayList<>(batches.size());
        for (AuthenticatedQueryDataSet.CommittedBatch batch : batches) {
          materialized.add(
              AuthenticatedQueryDataSet.materialize(
                  batch, Collections.singletonList(dataTypes.get(index))));
        }
        batches = materialized;
      }
      resolved.add(new SeriesCursor(batches, ascending));
    }
    cursors = Collections.unmodifiableList(resolved);
  }

  @Override
  public boolean hasNextWithoutConstraint() {
    for (SeriesCursor cursor : cursors) {
      if (cursor.hasCurrent()) {
        return true;
      }
    }
    return false;
  }

  @Override
  public RowRecord nextWithoutConstraint() {
    if (!hasNextWithoutConstraint()) {
      throw new IllegalStateException();
    }
    long timestamp = ascending ? Long.MAX_VALUE : Long.MIN_VALUE;
    for (SeriesCursor cursor : cursors) {
      if (cursor.hasCurrent()) {
        timestamp =
            ascending
                ? Math.min(timestamp, cursor.currentTimestamp())
                : Math.max(timestamp, cursor.currentTimestamp());
      }
    }
    RowRecord row = new RowRecord(timestamp);
    for (int index = 0; index < cursors.size(); index++) {
      SeriesCursor cursor = cursors.get(index);
      if (!cursor.hasCurrent() || cursor.currentTimestamp() != timestamp) {
        row.addField(null);
        continue;
      }
      Column value = cursor.currentValue();
      row.addField(value.getObject(cursor.getPosition()), dataTypes.get(index));
      cursor.advance();
    }
    return row;
  }

  private static final class SeriesCursor {
    private final List<AuthenticatedQueryDataSet.CommittedBatch> batches;
    private final boolean ascending;
    private int batchIndex;
    private int position;

    private SeriesCursor(
        List<AuthenticatedQueryDataSet.CommittedBatch> batches, boolean ascending) {
      this.batches = Collections.unmodifiableList(new ArrayList<>(batches));
      this.ascending = ascending;
      batchIndex = ascending ? 0 : batches.size() - 1;
      position = initialPosition();
      skipNullsAndEmptyBatches();
    }

    private boolean hasCurrent() {
      return batchIndex >= 0 && batchIndex < batches.size();
    }

    private int getPosition() {
      return position;
    }

    private long currentTimestamp() {
      return currentBatch().getTimeColumn().getLong(position);
    }

    private Column currentValue() {
      return currentBatch().getValueColumns().get(0);
    }

    private void advance() {
      position += ascending ? 1 : -1;
      skipNullsAndEmptyBatches();
    }

    private void skipNullsAndEmptyBatches() {
      while (hasCurrent()) {
        AuthenticatedQueryDataSet.CommittedBatch batch = currentBatch();
        while (position >= 0
            && position < batch.getPositionCount()
            && currentValue().isNull(position)) {
          position += ascending ? 1 : -1;
        }
        if (position >= 0 && position < batch.getPositionCount()) {
          return;
        }
        batchIndex += ascending ? 1 : -1;
        position = initialPosition();
      }
    }

    private int initialPosition() {
      if (ascending || !hasCurrent()) {
        return 0;
      }
      return currentBatch().getPositionCount() - 1;
    }

    private AuthenticatedQueryDataSet.CommittedBatch currentBatch() {
      return batches.get(batchIndex);
    }
  }
}
