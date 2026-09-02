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

import org.apache.tsfile.read.TsFileQueryOptions;
import org.apache.tsfile.read.common.RowRecord;
import org.apache.tsfile.read.common.TimeRange;

import java.io.IOException;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** Applies deletions and OFFSET/LIMIT without retaining the complete query result. */
public final class PaginatedQueryDataSet extends QueryDataSet {

  private final QueryDataSet source;
  private final TsFileQueryOptions options;
  private final boolean sourceInRequestedOrder;
  private RowRecord next;
  private long skipped;
  private long returned;
  private List<RowRecord> descendingRows;
  private int descendingIndex;

  public PaginatedQueryDataSet(
      QueryDataSet source, TsFileQueryOptions options, boolean sourceInRequestedOrder) {
    super(
        source == null ? null : source.getPaths(),
        source == null ? null : source.getDataTypes(),
        options != null && options.getScanOrder() == TsFileQueryOptions.ScanOrder.ASCENDING);
    if (source == null || options == null) {
      throw new IllegalArgumentException();
    }
    this.source = source;
    this.options = options;
    this.sourceInRequestedOrder = sourceInRequestedOrder;
    if (source instanceof AuthenticatedQueryDataSet) {
      skipped = ((AuthenticatedQueryDataSet) source).getPreAppliedOffset();
      if (skipped > options.getOffset()) {
        throw new IllegalArgumentException();
      }
    }
  }

  @Override
  public boolean hasNextWithoutConstraint() throws IOException {
    if (next != null) {
      return true;
    }
    if (returned >= options.getLimit()) {
      return false;
    }
    if (!sourceInRequestedOrder) {
      prepareBoundedDescendingRows();
      if (descendingIndex < descendingRows.size()) {
        next = descendingRows.get(descendingIndex++);
      }
      return next != null;
    }
    while (source.hasNext()) {
      RowRecord candidate = source.next();
      if (isDeleted(candidate.getTimestamp(), options.getDeletionIntervals())) {
        continue;
      }
      if (skipped < options.getOffset()) {
        skipped++;
        continue;
      }
      next = candidate;
      return true;
    }
    return false;
  }

  @Override
  public RowRecord nextWithoutConstraint() throws IOException {
    if (!hasNextWithoutConstraint()) {
      throw new IllegalStateException();
    }
    RowRecord result = next;
    next = null;
    returned++;
    return result;
  }

  private void prepareBoundedDescendingRows() throws IOException {
    if (descendingRows != null) {
      return;
    }
    long retainedLimit = saturatedAdd(options.getOffset(), options.getLimit());
    if (retainedLimit == 0) {
      descendingRows = Collections.emptyList();
      return;
    }
    ArrayDeque<RowRecord> tail = new ArrayDeque<>();
    while (source.hasNext()) {
      RowRecord row = source.next();
      if (isDeleted(row.getTimestamp(), options.getDeletionIntervals())) {
        continue;
      }
      tail.addLast(row);
      if (tail.size() > retainedLimit) {
        tail.removeFirst();
      }
    }
    List<RowRecord> retained = new ArrayList<>(tail);
    long newest = retained.size() - 1L - options.getOffset();
    if (newest < 0) {
      descendingRows = Collections.emptyList();
      return;
    }
    int count = Math.toIntExact(Math.min(options.getLimit(), newest + 1));
    List<RowRecord> selected = new ArrayList<>(count);
    for (long index = newest; index >= 0 && selected.size() < count; index--) {
      selected.add(retained.get(Math.toIntExact(index)));
    }
    descendingRows = Collections.unmodifiableList(selected);
  }

  private static boolean isDeleted(long timestamp, List<TimeRange> intervals) {
    for (TimeRange interval : intervals) {
      if (timestamp < interval.getMin()) {
        return false;
      }
      if (interval.contains(timestamp)) {
        return true;
      }
    }
    return false;
  }

  private static long saturatedAdd(long left, long right) {
    return left > Long.MAX_VALUE - right ? Long.MAX_VALUE : left + right;
  }
}
