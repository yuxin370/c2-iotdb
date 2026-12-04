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

package org.apache.tsfile.encoding.segment;

import org.apache.tsfile.block.column.Column;
import org.apache.tsfile.encoding.segment.QueryIntent.ScanOrder;
import org.apache.tsfile.encrypt.segment.QueryRequirement;
import org.apache.tsfile.read.common.block.column.NullColumn;
import org.apache.tsfile.read.common.block.column.SegmentedColumnBuilder;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/** Query-local logical positions stored as monotonic runs rather than one value per logical row. */
public final class LogicalPositionRanges {

  private final long[] runStarts;
  private final int[] runLengths;
  private final int[] runEnds;
  private final int positionCount;
  private final ScanOrder order;

  private LogicalPositionRanges(
      long[] runStarts, int[] runLengths, int positionCount, ScanOrder order) {
    this.runStarts = runStarts;
    this.runLengths = runLengths;
    this.positionCount = positionCount;
    this.order = order;
    runEnds = new int[runLengths.length];
    int end = 0;
    for (int index = 0; index < runLengths.length; index++) {
      end = Math.addExact(end, runLengths[index]);
      runEnds[index] = end;
    }
    if (end != positionCount) {
      throw new IllegalArgumentException();
    }
  }

  public static LogicalPositionRanges empty() {
    return new LogicalPositionRanges(new long[0], new int[0], 0, ScanOrder.ASCENDING);
  }

  public static LogicalPositionRanges fromRanges(
      List<QueryRequirement.LogicalRange> ranges, ScanOrder order) {
    if (ranges == null || order == null) {
      throw new IllegalArgumentException();
    }
    Builder builder = builder(order);
    if (order == ScanOrder.ASCENDING) {
      for (QueryRequirement.LogicalRange range : ranges) {
        builder.addRange(range.getStartInclusive(), range.getEndExclusive());
      }
    } else {
      for (int index = ranges.size() - 1; index >= 0; index--) {
        QueryRequirement.LogicalRange range = ranges.get(index);
        builder.addRange(range.getStartInclusive(), range.getEndExclusive());
      }
    }
    return builder.build();
  }

  public static Builder builder(ScanOrder order) {
    return new Builder(order);
  }

  public int getPositionCount() {
    return positionCount;
  }

  public int getRunCount() {
    return runStarts.length;
  }

  public boolean isEmpty() {
    return positionCount == 0;
  }

  boolean prefersIndexedGather() {
    // At most two positions per run on average. Indexing these positions avoids constructing
    // a separate region/column for almost every returned value.
    return getRunCount() > 1 && (long) positionCount <= 2L * getRunCount();
  }

  Column gatherFromContiguous(Column source, long first) {
    long last = getPosition(positionCount - 1);
    if (Math.min(runStarts[0], last) < first
        || Math.max(runStarts[0], last) - first >= source.getPositionCount()) {
      throw new IllegalArgumentException("selected positions are not a source subset");
    }
    int[] indexes = new int[positionCount];
    Cursor cursor = cursor();
    for (int i = 0; i < indexes.length; i++) {
      indexes[i] = Math.toIntExact(cursor.next() - first);
    }
    return source.getPositions(indexes, 0, indexes.length);
  }

  public ScanOrder getOrder() {
    return order;
  }

  public long getPosition(int position) {
    if (position < 0 || position >= positionCount) {
      throw new IndexOutOfBoundsException();
    }
    int run = Arrays.binarySearch(runEnds, position + 1);
    if (run < 0) {
      run = -run - 1;
    }
    int runOffset = position - (run == 0 ? 0 : runEnds[run - 1]);
    return order == ScanOrder.ASCENDING
        ? Math.addExact(runStarts[run], runOffset)
        : Math.subtractExact(runStarts[run], runOffset);
  }

  public Cursor cursor() {
    return new Cursor();
  }

  public List<QueryRequirement.LogicalRange> asAscendingRanges() {
    if (isEmpty()) {
      return Collections.emptyList();
    }
    List<QueryRequirement.LogicalRange> ranges = new ArrayList<>(runStarts.length);
    if (order == ScanOrder.ASCENDING) {
      for (int index = 0; index < runStarts.length; index++) {
        ranges.add(
            new QueryRequirement.LogicalRange(
                runStarts[index], Math.addExact(runStarts[index], runLengths[index])));
      }
    } else {
      for (int index = runStarts.length - 1; index >= 0; index--) {
        long endExclusive = Math.addExact(runStarts[index], 1);
        ranges.add(
            new QueryRequirement.LogicalRange(
                Math.subtractExact(endExclusive, runLengths[index]), endExclusive));
      }
    }
    return Collections.unmodifiableList(ranges);
  }

  /** Compatibility boundary for callers that explicitly require one position per row. */
  public long[] toArray() {
    long[] positions = new long[positionCount];
    Cursor cursor = cursor();
    int index = 0;
    while (cursor.hasNext()) {
      positions[index++] = cursor.next();
    }
    return positions;
  }

  public boolean hasSamePositions(LogicalPositionRanges other) {
    return other != null
        && positionCount == other.positionCount
        && order == other.order
        && Arrays.equals(runStarts, other.runStarts)
        && Arrays.equals(runLengths, other.runLengths);
  }

  /** Tests an ascending contiguous range directly against the compact run representation. */
  public boolean matchesAscendingRange(int positionOffset, long start, int length) {
    if (order != ScanOrder.ASCENDING
        || positionOffset < 0
        || length < 0
        || positionOffset > positionCount - length) {
      return false;
    }
    if (length == 0) {
      return true;
    }

    int run = Arrays.binarySearch(runEnds, positionOffset + 1);
    if (run < 0) {
      run = -run - 1;
    }
    int runOffset = positionOffset - (run == 0 ? 0 : runEnds[run - 1]);
    int matched = 0;
    while (matched < length) {
      long actualStart = Math.addExact(runStarts[run], runOffset);
      long expectedStart = Math.addExact(start, matched);
      if (actualStart != expectedStart) {
        return false;
      }
      int available = runLengths[run] - runOffset;
      int count = Math.min(length - matched, available);
      matched += count;
      run++;
      runOffset = 0;
    }
    return true;
  }

  /** Selects a compact logical-position subset while preserving encoded source ranges. */
  public Column selectFrom(Column source, LogicalPositionRanges selected) {
    if (source == null || selected == null || source.getPositionCount() != getPositionCount()) {
      throw new IllegalArgumentException();
    }
    if (hasSamePositions(selected)) {
      return source;
    }
    if (selected.isEmpty()) {
      return NullColumn.create(source.getDataType(), 0);
    }
    if (getRunCount() == 1 && order == ScanOrder.ASCENDING && selected.prefersIndexedGather()) {
      return selected.gatherFromContiguous(source, runStarts[0]);
    }
    if (order != selected.order) {
      int[] indexes = matchingIndexes(selected);
      return source.getPositions(indexes, 0, indexes.length);
    }
    SegmentedColumnBuilder builder =
        new SegmentedColumnBuilder(null, selected.positionCount, source.getDataType());
    Cursor sourceCursor = cursor();
    Cursor selectedCursor = selected.cursor();
    long sourcePosition = sourceCursor.hasNext() ? sourceCursor.next() : -1;
    int sourceIndex = 0;
    int rangeStart = -1;
    int rangeLength = 0;
    while (selectedCursor.hasNext()) {
      long selectedPosition = selectedCursor.next();
      while (sourcePosition != selectedPosition && sourceCursor.hasNext()) {
        sourcePosition = sourceCursor.next();
        sourceIndex++;
      }
      if (sourcePosition != selectedPosition) {
        throw new IllegalArgumentException("selected positions are not a source subset");
      }
      if (rangeStart < 0) {
        rangeStart = sourceIndex;
        rangeLength = 1;
      } else if (sourceIndex == rangeStart + rangeLength) {
        rangeLength++;
      } else {
        builder.appendRange(source, rangeStart, rangeLength);
        rangeStart = sourceIndex;
        rangeLength = 1;
      }
      if (sourceCursor.hasNext()) {
        sourcePosition = sourceCursor.next();
        sourceIndex++;
      }
    }
    if (rangeStart >= 0) {
      builder.appendRange(source, rangeStart, rangeLength);
    }
    return builder.build();
  }

  private int[] matchingIndexes(LogicalPositionRanges selected) {
    int[] indexes = new int[selected.positionCount];
    for (int selectedIndex = 0; selectedIndex < indexes.length; selectedIndex++) {
      int sourceIndex = findPosition(selected.getPosition(selectedIndex));
      if (sourceIndex < 0) {
        throw new IllegalArgumentException("selected positions are not a source subset");
      }
      indexes[selectedIndex] = sourceIndex;
    }
    return indexes;
  }

  private int findPosition(long target) {
    int low = 0;
    int high = positionCount - 1;
    while (low <= high) {
      int middle = (low + high) >>> 1;
      long candidate = getPosition(middle);
      if (candidate == target) {
        return middle;
      }
      boolean beforeTarget = order == ScanOrder.ASCENDING ? candidate < target : candidate > target;
      if (beforeTarget) {
        low = middle + 1;
      } else {
        high = middle - 1;
      }
    }
    return -1;
  }

  public final class Cursor {
    private int runIndex;
    private int offsetInRun;
    private int emitted;

    private Cursor() {}

    public boolean hasNext() {
      return emitted < positionCount;
    }

    public long next() {
      if (!hasNext()) {
        throw new IllegalStateException();
      }
      long position =
          order == ScanOrder.ASCENDING
              ? Math.addExact(runStarts[runIndex], offsetInRun)
              : Math.subtractExact(runStarts[runIndex], offsetInRun);
      emitted++;
      offsetInRun++;
      if (offsetInRun == runLengths[runIndex]) {
        runIndex++;
        offsetInRun = 0;
      }
      return position;
    }
  }

  public static final class Builder {
    private long[] runStarts = new long[4];
    private int[] runLengths = new int[4];
    private int runCount;
    private int positionCount;
    private final ScanOrder order;

    private Builder(ScanOrder order) {
      if (order == null) {
        throw new IllegalArgumentException();
      }
      this.order = order;
    }

    public Builder addPosition(long position) {
      return addOrderedRun(position, 1);
    }

    /** Adds an ascending half-open range while retaining this builder's declared output order. */
    public Builder addRange(long startInclusive, long endExclusive) {
      if (startInclusive < 0 || endExclusive <= startInclusive) {
        throw new IllegalArgumentException();
      }
      int length = Math.toIntExact(endExclusive - startInclusive);
      return addOrderedRun(
          order == ScanOrder.ASCENDING ? startInclusive : endExclusive - 1, length);
    }

    private Builder addOrderedRun(long first, int length) {
      if (first < 0 || length <= 0) {
        throw new IllegalArgumentException();
      }
      if (runCount > 0) {
        int previous = runCount - 1;
        long previousLast =
            order == ScanOrder.ASCENDING
                ? Math.addExact(runStarts[previous], runLengths[previous] - 1L)
                : Math.subtractExact(runStarts[previous], runLengths[previous] - 1L);
        long expected =
            order == ScanOrder.ASCENDING
                ? Math.addExact(previousLast, 1)
                : Math.subtractExact(previousLast, 1);
        if (first == expected) {
          runLengths[previous] = Math.addExact(runLengths[previous], length);
          positionCount = Math.addExact(positionCount, length);
          return this;
        }
        if ((order == ScanOrder.ASCENDING && first <= previousLast)
            || (order == ScanOrder.DESCENDING && first >= previousLast)) {
          throw new IllegalArgumentException("positions must be strictly monotonic");
        }
      }
      ensureCapacity(runCount + 1);
      runStarts[runCount] = first;
      runLengths[runCount] = length;
      runCount++;
      positionCount = Math.addExact(positionCount, length);
      return this;
    }

    public LogicalPositionRanges build() {
      return new LogicalPositionRanges(
          Arrays.copyOf(runStarts, runCount),
          Arrays.copyOf(runLengths, runCount),
          positionCount,
          order);
    }

    private void ensureCapacity(int required) {
      if (required <= runStarts.length) {
        return;
      }
      int capacity = Math.max(required, runStarts.length * 2);
      runStarts = Arrays.copyOf(runStarts, capacity);
      runLengths = Arrays.copyOf(runLengths, capacity);
    }
  }
}
