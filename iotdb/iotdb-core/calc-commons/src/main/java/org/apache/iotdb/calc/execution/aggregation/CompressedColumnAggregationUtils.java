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

package org.apache.iotdb.calc.execution.aggregation;

import org.apache.tsfile.block.column.Column;
import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.read.common.block.column.DeltaEncodedColumn;
import org.apache.tsfile.read.common.block.column.DeltaEncodedColumn.SumSummary;
import org.apache.tsfile.read.common.block.column.DictionaryColumn;
import org.apache.tsfile.read.common.block.column.RunLengthEncodedColumn;
import org.apache.tsfile.read.common.block.column.SegmentedColumn;
import org.apache.tsfile.utils.BitMap;

import java.util.Arrays;
import java.util.Optional;
import java.util.function.IntConsumer;

/** Utilities for aggregating encoded columns without expanding their logical values. */
public final class CompressedColumnAggregationUtils {

  private CompressedColumnAggregationUtils() {}

  /** Summarizes only SUM and COUNT, using pack metadata when an encoded column provides it. */
  public static NumericSummary summarizeSumAndCount(
      Column column, TSDataType dataType, int positionCount, BitMap bitMap) {
    return summarizeSumAndCount(
        column,
        dataType,
        positionCount,
        bitMap == null
            ? Selection.all(positionCount)
            : Selection.fromBitMap(positionCount, bitMap));
  }

  public static NumericSummary summarizeSumAndCount(
      Column column,
      TSDataType dataType,
      int positionCount,
      int[] selectedPositions,
      int selectedPositionCount) {
    return summarizeSumAndCount(
        column,
        dataType,
        positionCount,
        Selection.fromPositions(positionCount, selectedPositions, selectedPositionCount));
  }

  public static NumericSummary summarizeSumAndCount(Column column, TSDataType dataType) {
    return summarizeSumAndCount(
        column, dataType, column.getPositionCount(), Selection.all(column.getPositionCount()));
  }

  private static NumericSummary summarizeSumAndCount(
      Column column, TSDataType dataType, int positionCount, Selection selection) {
    if (positionCount < 0 || positionCount > column.getPositionCount()) {
      throw new IllegalArgumentException("positionCount is outside the column");
    }
    NumericSummary summary = new NumericSummary(dataType);
    summarizeSumAndCount(column, 0, positionCount, selection, summary);
    return summary;
  }

  public static NumericSummary summarize(
      Column column, TSDataType dataType, int positionCount, BitMap bitMap) {
    return summarize(
        column,
        dataType,
        positionCount,
        bitMap == null
            ? Selection.all(positionCount)
            : Selection.fromBitMap(positionCount, bitMap));
  }

  public static NumericSummary summarize(
      Column column,
      TSDataType dataType,
      int positionCount,
      int[] selectedPositions,
      int selectedPositionCount) {
    return summarize(
        column,
        dataType,
        positionCount,
        Selection.fromPositions(positionCount, selectedPositions, selectedPositionCount));
  }

  public static NumericSummary summarize(Column column, TSDataType dataType) {
    return summarize(
        column, dataType, column.getPositionCount(), Selection.all(column.getPositionCount()));
  }

  private static NumericSummary summarize(
      Column column, TSDataType dataType, int positionCount, Selection selection) {
    if (positionCount < 0 || positionCount > column.getPositionCount()) {
      throw new IllegalArgumentException("positionCount is outside the column");
    }
    NumericSummary summary = new NumericSummary(dataType);
    forEachValue(column, 0, positionCount, selection, summary::add);
    return summary;
  }

  public static long countNonNull(Column column, int positionCount, BitMap bitMap) {
    return countNonNull(
        column,
        positionCount,
        bitMap == null
            ? Selection.all(positionCount)
            : Selection.fromBitMap(positionCount, bitMap));
  }

  public static long countNonNull(
      Column column, int positionCount, int[] selectedPositions, int selectedPositionCount) {
    return countNonNull(
        column,
        positionCount,
        Selection.fromPositions(positionCount, selectedPositions, selectedPositionCount));
  }

  public static long countNonNull(Column column) {
    return countNonNull(
        column, column.getPositionCount(), Selection.all(column.getPositionCount()));
  }

  public static void forEachSelectedValue(
      Column column, int positionCount, BitMap bitMap, ValueConsumer consumer) {
    forEachSelectedValue(
        column,
        positionCount,
        bitMap == null ? Selection.all(positionCount) : Selection.fromBitMap(positionCount, bitMap),
        consumer);
  }

  public static void forEachSelectedValue(
      Column column,
      int positionCount,
      int[] selectedPositions,
      int selectedPositionCount,
      ValueConsumer consumer) {
    forEachSelectedValue(
        column,
        positionCount,
        Selection.fromPositions(positionCount, selectedPositions, selectedPositionCount),
        consumer);
  }

  public static void forEachSelectedValue(Column column, ValueConsumer consumer) {
    forEachSelectedValue(
        column, column.getPositionCount(), Selection.all(column.getPositionCount()), consumer);
  }

  private static long countNonNull(Column column, int positionCount, Selection selection) {
    long[] count = new long[1];
    forEachSelectedValue(
        column,
        positionCount,
        selection,
        (value, position, repetitions) -> count[0] += repetitions);
    return count[0];
  }

  private static void forEachSelectedValue(
      Column column, int positionCount, Selection selection, ValueConsumer consumer) {
    if (positionCount < 0 || positionCount > column.getPositionCount()) {
      throw new IllegalArgumentException("positionCount is outside the column");
    }
    forEachValue(column, 0, positionCount, selection, consumer);
  }

  private static void forEachValue(
      Column column,
      int logicalOffset,
      int positionCount,
      Selection selection,
      ValueConsumer consumer) {
    if (positionCount == 0 || !selection.hasSelected(logicalOffset, positionCount)) {
      return;
    }
    if (column instanceof SegmentedColumn) {
      SegmentedColumn segmentedColumn = (SegmentedColumn) column;
      int remaining = positionCount;
      for (int i = 0; i < segmentedColumn.getSegmentCount() && remaining > 0; i++) {
        Column segment = segmentedColumn.getSegment(i);
        int segmentLength = Math.min(segment.getPositionCount(), remaining);
        forEachValue(
            segment,
            logicalOffset + segmentedColumn.getSegmentOffset(i),
            segmentLength,
            selection,
            consumer);
        remaining -= segmentLength;
      }
      return;
    }
    if (column instanceof RunLengthEncodedColumn) {
      Column value = ((RunLengthEncodedColumn) column).getValue();
      if (!value.isNull(0)) {
        consumer.accept(value, 0, selection.countSelected(logicalOffset, positionCount));
      }
      return;
    }
    if (column instanceof DictionaryColumn) {
      forEachDictionary(
          (DictionaryColumn) column, logicalOffset, positionCount, selection, consumer);
      return;
    }

    selection.forEachSelected(
        logicalOffset,
        positionCount,
        position -> {
          int columnPosition = position - logicalOffset;
          if (!column.isNull(columnPosition)) {
            consumer.accept(column, columnPosition, 1);
          }
        });
  }

  private static void summarizeSumAndCount(
      Column column,
      int logicalOffset,
      int positionCount,
      Selection selection,
      NumericSummary summary) {
    if (positionCount == 0 || !selection.hasSelected(logicalOffset, positionCount)) {
      return;
    }
    if (column instanceof SegmentedColumn) {
      SegmentedColumn segmentedColumn = (SegmentedColumn) column;
      int remaining = positionCount;
      for (int i = 0; i < segmentedColumn.getSegmentCount() && remaining > 0; i++) {
        Column segment = segmentedColumn.getSegment(i);
        int segmentLength = Math.min(segment.getPositionCount(), remaining);
        summarizeSumAndCount(
            segment,
            logicalOffset + segmentedColumn.getSegmentOffset(i),
            segmentLength,
            selection,
            summary);
        remaining -= segmentLength;
      }
      return;
    }
    if (column instanceof DeltaEncodedColumn) {
      DeltaEncodedColumn deltaColumn = (DeltaEncodedColumn) column;
      int selectedCount = selection.countSelected(logicalOffset, positionCount);
      Optional<SumSummary> packSummary;
      if (selectedCount == positionCount) {
        packSummary =
            positionCount == deltaColumn.getPositionCount()
                ? deltaColumn.getSumSummary()
                : deltaColumn.getSumSummary(0, positionCount);
      } else {
        int[] relativePositions =
            selection.copySelectedRelative(logicalOffset, positionCount, selectedCount);
        packSummary = deltaColumn.getSumSummary(relativePositions, selectedCount);
      }
      if (packSummary.isPresent()) {
        summary.add(packSummary.get());
        return;
      }
    }
    if (column instanceof DictionaryColumn
        && summarizeMonotonicDeltaDictionary(
            (DictionaryColumn) column, logicalOffset, positionCount, selection, summary)) {
      return;
    }
    forEachValue(column, logicalOffset, positionCount, selection, summary::addSumAndCount);
  }

  /**
   * Summarizes dictionary views produced by filtering a Delta column. Filtered views retain
   * strictly increasing source positions, so the underlying pack can consume those positions
   * directly instead of reconstructing each selected absolute value.
   */
  private static boolean summarizeMonotonicDeltaDictionary(
      DictionaryColumn column,
      int logicalOffset,
      int positionCount,
      Selection selection,
      NumericSummary summary) {
    if (!(column.getDictionary() instanceof DeltaEncodedColumn)) {
      return false;
    }
    int selectedCount = selection.countSelected(logicalOffset, positionCount);
    if (selectedCount == positionCount && column.hasStrictlyIncreasingIds()) {
      Optional<SumSummary> packSummary =
          ((DeltaEncodedColumn) column.getDictionary())
              .getSumSummary(column.getRawIds(), column.getRawIdsOffset(), positionCount);
      if (!packSummary.isPresent()) {
        return false;
      }
      summary.add(packSummary.get());
      return true;
    }
    int[] dictionaryPositions = new int[selectedCount];
    int[] selectedIndex = new int[1];
    int[] previousDictionaryPosition = new int[] {-1};
    boolean[] monotonic = new boolean[] {true};
    selection.forEachSelected(
        logicalOffset,
        positionCount,
        position -> {
          int dictionaryPosition = column.getId(position - logicalOffset);
          if (dictionaryPosition <= previousDictionaryPosition[0]) {
            monotonic[0] = false;
          }
          previousDictionaryPosition[0] = dictionaryPosition;
          dictionaryPositions[selectedIndex[0]++] = dictionaryPosition;
        });
    if (!monotonic[0]) {
      return false;
    }
    Optional<SumSummary> packSummary =
        ((DeltaEncodedColumn) column.getDictionary())
            .getSumSummary(dictionaryPositions, selectedCount);
    if (!packSummary.isPresent()) {
      return false;
    }
    summary.add(packSummary.get());
    return true;
  }

  private static void forEachDictionary(
      DictionaryColumn column,
      int logicalOffset,
      int positionCount,
      Selection selection,
      ValueConsumer consumer) {
    Column dictionary = column.getDictionary();
    if (selection.isAllSelected(logicalOffset, positionCount)
        && positionCount == column.getPositionCount()
        && column.hasStrictlyIncreasingIds()) {
      int[] ids = column.getRawIds();
      int idsOffset = column.getRawIdsOffset();
      for (int position = 0; position < positionCount; position++) {
        int id = ids[idsOffset + position];
        if (!dictionary.isNull(id)) {
          consumer.accept(dictionary, id, 1);
        }
      }
      return;
    }
    int[] counts = new int[dictionary.getPositionCount()];
    selection.forEachSelected(
        logicalOffset, positionCount, position -> counts[column.getId(position - logicalOffset)]++);
    for (int id = 0; id < counts.length; id++) {
      if (counts[id] > 0 && !dictionary.isNull(id)) {
        consumer.accept(dictionary, id, counts[id]);
      }
    }
  }

  @FunctionalInterface
  public interface ValueConsumer {
    void accept(Column column, int position, long repetitions);
  }

  public static final class NumericSummary {
    private final TSDataType dataType;
    private long count;
    private double sum;
    private double mean;
    private double m2;
    private int extremeInt;
    private long extremeLong;
    private float extremeFloat;
    private double extremeDouble;

    private NumericSummary(TSDataType dataType) {
      this.dataType = dataType;
    }

    public long getCount() {
      return count;
    }

    public double getSum() {
      return sum;
    }

    public double getMean() {
      return mean;
    }

    public double getM2() {
      return m2;
    }

    public int getExtremeInt() {
      return extremeInt;
    }

    public long getExtremeLong() {
      return extremeLong;
    }

    public float getExtremeFloat() {
      return extremeFloat;
    }

    public double getExtremeDouble() {
      return extremeDouble;
    }

    private void add(Column column, int position, long repetitions) {
      if (repetitions == 0) {
        return;
      }
      boolean firstValue = count == 0;
      switch (dataType) {
        case INT32:
          int intValue = column.getInt(position);
          updateMoments(intValue, repetitions);
          if (firstValue || compareExtreme(intValue, extremeInt) > 0) {
            extremeInt = intValue;
          }
          break;
        case INT64:
          long longValue = column.getLong(position);
          updateMoments(longValue, repetitions);
          if (firstValue || compareExtreme(longValue, extremeLong) > 0) {
            extremeLong = longValue;
          }
          break;
        case FLOAT:
          float floatValue = column.getFloat(position);
          updateMoments(floatValue, repetitions);
          if (firstValue || isMoreExtreme(floatValue, extremeFloat)) {
            extremeFloat = floatValue;
          }
          break;
        case DOUBLE:
          double doubleValue = column.getDouble(position);
          updateMoments(doubleValue, repetitions);
          if (firstValue || isMoreExtreme(doubleValue, extremeDouble)) {
            extremeDouble = doubleValue;
          }
          break;
        default:
          throw new IllegalArgumentException("Unsupported numeric data type: " + dataType);
      }
    }

    private void addSumAndCount(Column column, int position, long repetitions) {
      if (repetitions == 0) {
        return;
      }
      switch (dataType) {
        case INT32:
          sum += column.getInt(position) * (double) repetitions;
          break;
        case INT64:
          sum += column.getLong(position) * (double) repetitions;
          break;
        case FLOAT:
          sum += column.getFloat(position) * (double) repetitions;
          break;
        case DOUBLE:
          sum += column.getDouble(position) * repetitions;
          break;
        default:
          throw new IllegalArgumentException("Unsupported numeric data type: " + dataType);
      }
      count += repetitions;
    }

    private void add(SumSummary packSummary) {
      count += packSummary.getCount();
      sum += packSummary.getSum();
    }

    private void updateMoments(double value, long repetitions) {
      long newCount = count + repetitions;
      double delta = value - mean;
      m2 += delta * delta * count * repetitions / newCount;
      mean += delta * repetitions / newCount;
      sum += value * repetitions;
      count = newCount;
    }

    private static int compareExtreme(int left, int right) {
      int absComparison = Long.compare(Math.abs((long) left), Math.abs((long) right));
      return absComparison == 0 ? Integer.compare(left, right) : absComparison;
    }

    private static int compareExtreme(long left, long right) {
      int absComparison;
      if (left == Long.MIN_VALUE) {
        absComparison = right == Long.MIN_VALUE ? 0 : 1;
      } else if (right == Long.MIN_VALUE) {
        absComparison = -1;
      } else {
        absComparison = Long.compare(Math.abs(left), Math.abs(right));
      }
      return absComparison == 0 ? Long.compare(left, right) : absComparison;
    }

    private static boolean isMoreExtreme(float left, float right) {
      float leftAbs = Math.abs(left);
      float rightAbs = Math.abs(right);
      return leftAbs > rightAbs || leftAbs == rightAbs && left > right;
    }

    private static boolean isMoreExtreme(double left, double right) {
      double leftAbs = Math.abs(left);
      double rightAbs = Math.abs(right);
      return leftAbs > rightAbs || leftAbs == rightAbs && left > right;
    }
  }

  private static final class Selection {
    private final int positionCount;
    private final BitMap bitMap;
    private final int[] selectedPositions;
    private final int selectedPositionCount;

    private Selection(
        int positionCount, BitMap bitMap, int[] selectedPositions, int selectedPositionCount) {
      this.positionCount = positionCount;
      this.bitMap = bitMap;
      this.selectedPositions = selectedPositions;
      this.selectedPositionCount = selectedPositionCount;
    }

    private static Selection all(int positionCount) {
      return new Selection(positionCount, null, null, positionCount);
    }

    private static Selection fromBitMap(int positionCount, BitMap bitMap) {
      if (bitMap.getSize() < positionCount) {
        throw new IllegalArgumentException("bitmap is shorter than positionCount");
      }
      return new Selection(positionCount, bitMap, null, -1);
    }

    private static Selection fromPositions(
        int positionCount, int[] selectedPositions, int selectedPositionCount) {
      if (selectedPositionCount < 0 || selectedPositionCount > selectedPositions.length) {
        throw new IllegalArgumentException("selectedPositionCount is invalid");
      }
      int previous = -1;
      for (int i = 0; i < selectedPositionCount; i++) {
        int position = selectedPositions[i];
        if (position <= previous || position >= positionCount) {
          throw new IllegalArgumentException(
              "selected positions must be strictly increasing and inside positionCount");
        }
        previous = position;
      }
      return new Selection(positionCount, null, selectedPositions, selectedPositionCount);
    }

    private boolean hasSelected(int start, int length) {
      if (selectedPositions == null) {
        if (bitMap == null) {
          return length > 0;
        }
        for (int i = start; i < start + length; i++) {
          if (bitMap.isMarked(i)) {
            return true;
          }
        }
        return false;
      }
      int index = Arrays.binarySearch(selectedPositions, 0, selectedPositionCount, start);
      index = index >= 0 ? index : -index - 1;
      return index < selectedPositionCount && selectedPositions[index] < start + length;
    }

    private int countSelected(int start, int length) {
      int end = Math.min(start + length, positionCount);
      if (selectedPositions != null) {
        int startIndex = Arrays.binarySearch(selectedPositions, 0, selectedPositionCount, start);
        startIndex = startIndex >= 0 ? startIndex : -startIndex - 1;
        int endIndex = Arrays.binarySearch(selectedPositions, 0, selectedPositionCount, end);
        endIndex = endIndex >= 0 ? endIndex : -endIndex - 1;
        return endIndex - startIndex;
      }
      if (bitMap == null) {
        return length;
      }
      int count = 0;
      for (int position = start; position < end; position++) {
        if (bitMap.isMarked(position)) {
          count++;
        }
      }
      return count;
    }

    private boolean isAllSelected(int start, int length) {
      if (length == 0) {
        return true;
      }
      if (selectedPositions != null) {
        return countSelected(start, length) == length;
      }
      if (bitMap == null) {
        return true;
      }
      int end = Math.min(start + length, positionCount);
      for (int position = start; position < end; position++) {
        if (!bitMap.isMarked(position)) {
          return false;
        }
      }
      return end - start == length;
    }

    private void forEachSelected(int start, int length, IntConsumer consumer) {
      int end = Math.min(start + length, positionCount);
      if (selectedPositions != null) {
        int index = Arrays.binarySearch(selectedPositions, 0, selectedPositionCount, start);
        index = index >= 0 ? index : -index - 1;
        while (index < selectedPositionCount && selectedPositions[index] < end) {
          consumer.accept(selectedPositions[index++]);
        }
        return;
      }
      for (int position = start; position < end; position++) {
        if (bitMap == null || bitMap.isMarked(position)) {
          consumer.accept(position);
        }
      }
    }

    private int[] copySelectedRelative(int start, int length, int selectedCount) {
      int[] result = new int[selectedCount];
      int[] index = new int[1];
      forEachSelected(start, length, position -> result[index[0]++] = position - start);
      return result;
    }
  }
}
