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

package org.apache.tsfile.read.filter.basic;

import org.apache.tsfile.block.column.Column;
import org.apache.tsfile.read.common.block.TsBlock;
import org.apache.tsfile.read.common.block.column.DictionaryColumn;
import org.apache.tsfile.read.common.block.column.RunLengthEncodedColumn;
import org.apache.tsfile.read.common.block.column.SegmentedColumn;
import org.apache.tsfile.read.filter.operator.And;
import org.apache.tsfile.read.filter.operator.Not;
import org.apache.tsfile.read.filter.operator.Or;
import org.apache.tsfile.read.filter.operator.ValueIsNotNullOperator;
import org.apache.tsfile.read.filter.operator.ValueIsNullOperator;
import org.apache.tsfile.utils.BitMap;

/** Evaluates a value predicate once per reusable physical value in an encoded column. */
public final class EncodedColumnFilterUtils {

  private EncodedColumnFilterUtils() {}

  public static boolean isReusableEncoding(Column column) {
    return column instanceof RunLengthEncodedColumn
        || column instanceof DictionaryColumn
        || column instanceof SegmentedColumn;
  }

  /** Returns whether every value-filter leaf can be evaluated on a reusable encoded column. */
  public static boolean supportsEncodedValueFilter(Filter filter, TsBlock block) {
    if (filter instanceof And || filter instanceof Or) {
      BinaryLogicalFilter logical = (BinaryLogicalFilter) filter;
      return supportsEncodedValueFilter(logical.getLeft(), block)
          && supportsEncodedValueFilter(logical.getRight(), block);
    }
    if (filter instanceof Not) {
      return supportsEncodedValueFilter(((Not) filter).getFilter(), block);
    }
    if (!(filter instanceof ValueFilter)) {
      return false;
    }
    int measurementIndex = ((ValueFilter) filter).getMeasurementIndex();
    return measurementIndex >= 0
        && measurementIndex < block.getValueColumnCount()
        && isReusableEncoding(block.getColumn(measurementIndex));
  }

  /** Evaluates a supported value-filter tree using compact bitmaps and encoded physical values. */
  public static BitMap satisfyEncodedValueFilter(Filter filter, TsBlock block, BitMap selection) {
    if (!supportsEncodedValueFilter(filter, block)
        || selection.getSize() != block.getPositionCount()) {
      throw new IllegalArgumentException("unsupported encoded value filter");
    }
    if (filter instanceof And) {
      BinaryLogicalFilter logical = (BinaryLogicalFilter) filter;
      BitMap left = satisfyEncodedValueFilter(logical.getLeft(), block, selection);
      return satisfyEncodedValueFilter(logical.getRight(), block, left);
    }
    if (filter instanceof Or) {
      BinaryLogicalFilter logical = (BinaryLogicalFilter) filter;
      BitMap left = satisfyEncodedValueFilter(logical.getLeft(), block, selection);
      BitMap right = satisfyEncodedValueFilter(logical.getRight(), block, selection);
      return union(left, right);
    }
    if (filter instanceof Not) {
      BitMap inner = satisfyEncodedValueFilter(((Not) filter).getFilter(), block, selection);
      BitMap result = selection.clone();
      for (int position = 0; position < result.getSize(); position++) {
        if (inner.isMarked(position)) {
          result.unmark(position);
        }
      }
      return result;
    }
    ValueFilter valueFilter = (ValueFilter) filter;
    Column column = block.getColumn(valueFilter.getMeasurementIndex());
    if (filter instanceof ValueIsNullOperator) {
      return satisfyNulls(column, selection, true);
    }
    if (filter instanceof ValueIsNotNullOperator) {
      return satisfyNulls(column, selection, false);
    }
    return satisfy(
        column,
        selection,
        (valueColumn, position) -> valueFilter.satisfy(0, valueColumn.getObject(position)));
  }

  private static BitMap union(BitMap left, BitMap right) {
    BitMap result = left.clone();
    byte[] resultBytes = result.getByteArray();
    byte[] rightBytes = right.getByteArray();
    for (int index = 0; index < resultBytes.length; index++) {
      resultBytes[index] |= rightBytes[index];
    }
    return result;
  }

  public static boolean[] satisfy(
      Column column, boolean[] selection, ColumnValuePredicate valuePredicate) {
    if (selection.length != column.getPositionCount()) {
      throw new IllegalArgumentException(
          "selection and value column have different position counts: "
              + selection.length
              + " != "
              + column.getPositionCount());
    }
    boolean[] result = new boolean[selection.length];
    evaluate(column, selection, result, 0, false, valuePredicate);
    return result;
  }

  public static boolean[] satisfyNulls(Column column, boolean[] selection, boolean nullMatches) {
    if (selection.length != column.getPositionCount()) {
      throw new IllegalArgumentException(
          "selection and value column have different position counts: "
              + selection.length
              + " != "
              + column.getPositionCount());
    }
    boolean[] result = new boolean[selection.length];
    evaluate(
        column,
        selection,
        result,
        0,
        true,
        (valueColumn, position) -> valueColumn.isNull(position) == nullMatches);
    return result;
  }

  /**
   * Evaluates an encoded column using the existing compact bitmap representation.
   *
   * <p>A marked bit means that the logical position is selected. This overload is intended for
   * scan/filter pipelines that do not otherwise require the legacy row-sized {@code boolean[]}
   * contract.
   */
  public static BitMap satisfy(
      Column column, BitMap selection, ColumnValuePredicate valuePredicate) {
    validateSelection(column, selection);
    BitMap result = new BitMap(selection.getSize());
    evaluate(column, selection, result, 0, false, valuePredicate);
    return result;
  }

  /** Evaluates IS NULL/IS NOT NULL without allocating a logical-row-sized boolean array. */
  public static BitMap satisfyNulls(Column column, BitMap selection, boolean nullMatches) {
    validateSelection(column, selection);
    BitMap result = new BitMap(selection.getSize());
    evaluate(
        column,
        selection,
        result,
        0,
        true,
        (valueColumn, position) -> valueColumn.isNull(position) == nullMatches);
    return result;
  }

  /**
   * Visits contiguous logical ranges satisfying a predicate without allocating one entry per
   * logical row. RLE values are evaluated once and dictionary values once per dictionary entry.
   */
  public static void forEachSatisfyingRange(
      Column column, ColumnValuePredicate valuePredicate, RangeConsumer consumer) {
    if (column == null || valuePredicate == null || consumer == null) {
      throw new IllegalArgumentException();
    }
    evaluateRanges(column, 0, valuePredicate, consumer);
  }

  private static void evaluateRanges(
      Column column,
      int logicalOffset,
      ColumnValuePredicate valuePredicate,
      RangeConsumer consumer) {
    if (column instanceof SegmentedColumn) {
      SegmentedColumn segmented = (SegmentedColumn) column;
      for (int index = 0; index < segmented.getSegmentCount(); index++) {
        evaluateRanges(
            segmented.getSegment(index),
            logicalOffset + segmented.getSegmentOffset(index),
            valuePredicate,
            consumer);
      }
      return;
    }
    if (column instanceof RunLengthEncodedColumn) {
      Column value = ((RunLengthEncodedColumn) column).getValue();
      if (!value.isNull(0) && valuePredicate.test(value, 0)) {
        consumer.accept(logicalOffset, column.getPositionCount());
      }
      return;
    }
    if (column instanceof DictionaryColumn) {
      DictionaryColumn dictionaryColumn = (DictionaryColumn) column;
      Column dictionary = dictionaryColumn.getDictionary();
      boolean[] matchingIds = new boolean[dictionary.getPositionCount()];
      for (int id = 0; id < matchingIds.length; id++) {
        matchingIds[id] = !dictionary.isNull(id) && valuePredicate.test(dictionary, id);
      }
      emitMatchingRanges(
          column.getPositionCount(),
          logicalOffset,
          position -> matchingIds[dictionaryColumn.getId(position)],
          consumer);
      return;
    }
    emitMatchingRanges(
        column.getPositionCount(),
        logicalOffset,
        position -> !column.isNull(position) && valuePredicate.test(column, position),
        consumer);
  }

  private static void emitMatchingRanges(
      int positionCount, int logicalOffset, PositionPredicate predicate, RangeConsumer consumer) {
    int rangeStart = -1;
    for (int position = 0; position < positionCount; position++) {
      if (predicate.test(position)) {
        if (rangeStart < 0) {
          rangeStart = position;
        }
      } else if (rangeStart >= 0) {
        consumer.accept(logicalOffset + rangeStart, position - rangeStart);
        rangeStart = -1;
      }
    }
    if (rangeStart >= 0) {
      consumer.accept(logicalOffset + rangeStart, positionCount - rangeStart);
    }
  }

  private static void validateSelection(Column column, BitMap selection) {
    if (column == null || selection == null || selection.getSize() != column.getPositionCount()) {
      throw new IllegalArgumentException(
          "selection and value column have different position counts");
    }
  }

  private static void evaluate(
      Column column,
      boolean[] selection,
      boolean[] result,
      int resultOffset,
      boolean evaluateNulls,
      ColumnValuePredicate valuePredicate) {
    if (column instanceof SegmentedColumn) {
      SegmentedColumn segmentedColumn = (SegmentedColumn) column;
      for (int i = 0; i < segmentedColumn.getSegmentCount(); i++) {
        evaluate(
            segmentedColumn.getSegment(i),
            selection,
            result,
            resultOffset + segmentedColumn.getSegmentOffset(i),
            evaluateNulls,
            valuePredicate);
      }
      return;
    }

    if (column instanceof RunLengthEncodedColumn) {
      evaluateRunLengthEncoded(
          (RunLengthEncodedColumn) column,
          selection,
          result,
          resultOffset,
          evaluateNulls,
          valuePredicate);
      return;
    }

    if (column instanceof DictionaryColumn) {
      evaluateDictionary(
          (DictionaryColumn) column,
          selection,
          result,
          resultOffset,
          evaluateNulls,
          valuePredicate);
      return;
    }

    for (int i = 0; i < column.getPositionCount(); i++) {
      if (selection[resultOffset + i] && (evaluateNulls || !column.isNull(i))) {
        result[resultOffset + i] = valuePredicate.test(column, i);
      }
    }
  }

  private static void evaluate(
      Column column,
      BitMap selection,
      BitMap result,
      int resultOffset,
      boolean evaluateNulls,
      ColumnValuePredicate valuePredicate) {
    if (column instanceof SegmentedColumn) {
      SegmentedColumn segmentedColumn = (SegmentedColumn) column;
      for (int i = 0; i < segmentedColumn.getSegmentCount(); i++) {
        evaluate(
            segmentedColumn.getSegment(i),
            selection,
            result,
            resultOffset + segmentedColumn.getSegmentOffset(i),
            evaluateNulls,
            valuePredicate);
      }
      return;
    }

    if (column instanceof RunLengthEncodedColumn) {
      evaluateRunLengthEncoded(
          (RunLengthEncodedColumn) column,
          selection,
          result,
          resultOffset,
          evaluateNulls,
          valuePredicate);
      return;
    }

    if (column instanceof DictionaryColumn) {
      evaluateDictionary(
          (DictionaryColumn) column,
          selection,
          result,
          resultOffset,
          evaluateNulls,
          valuePredicate);
      return;
    }

    for (int i = 0; i < column.getPositionCount(); i++) {
      int logicalPosition = resultOffset + i;
      if (selection.isMarked(logicalPosition)
          && (evaluateNulls || !column.isNull(i))
          && valuePredicate.test(column, i)) {
        result.mark(logicalPosition);
      }
    }
  }

  private static void evaluateRunLengthEncoded(
      RunLengthEncodedColumn column,
      boolean[] selection,
      boolean[] result,
      int resultOffset,
      boolean evaluateNulls,
      ColumnValuePredicate valuePredicate) {
    boolean selected = false;
    for (int i = 0; i < column.getPositionCount(); i++) {
      if (selection[resultOffset + i]) {
        selected = true;
        break;
      }
    }
    if (!selected) {
      return;
    }

    Column value = column.getValue();
    boolean matches = (evaluateNulls || !value.isNull(0)) && valuePredicate.test(value, 0);
    if (!matches) {
      return;
    }
    for (int i = 0; i < column.getPositionCount(); i++) {
      result[resultOffset + i] = selection[resultOffset + i];
    }
  }

  private static void evaluateRunLengthEncoded(
      RunLengthEncodedColumn column,
      BitMap selection,
      BitMap result,
      int resultOffset,
      boolean evaluateNulls,
      ColumnValuePredicate valuePredicate) {
    boolean hasSelectedPosition = false;
    for (int i = 0; i < column.getPositionCount(); i++) {
      if (selection.isMarked(resultOffset + i)) {
        hasSelectedPosition = true;
        break;
      }
    }
    if (!hasSelectedPosition) {
      return;
    }

    Column value = column.getValue();
    if ((evaluateNulls || !value.isNull(0)) && valuePredicate.test(value, 0)) {
      result.merge(selection, resultOffset, resultOffset, column.getPositionCount());
    }
  }

  private static void evaluateDictionary(
      DictionaryColumn column,
      boolean[] selection,
      boolean[] result,
      int resultOffset,
      boolean evaluateNulls,
      ColumnValuePredicate valuePredicate) {
    Column dictionary = column.getDictionary();
    boolean[] evaluated = new boolean[dictionary.getPositionCount()];
    boolean[] matches = new boolean[dictionary.getPositionCount()];
    for (int i = 0; i < column.getPositionCount(); i++) {
      if (!selection[resultOffset + i]) {
        continue;
      }
      int dictionaryIndex = column.getId(i);
      if (!evaluated[dictionaryIndex]) {
        evaluated[dictionaryIndex] = true;
        matches[dictionaryIndex] =
            (evaluateNulls || !dictionary.isNull(dictionaryIndex))
                && valuePredicate.test(dictionary, dictionaryIndex);
      }
      result[resultOffset + i] = matches[dictionaryIndex];
    }
  }

  private static void evaluateDictionary(
      DictionaryColumn column,
      BitMap selection,
      BitMap result,
      int resultOffset,
      boolean evaluateNulls,
      ColumnValuePredicate valuePredicate) {
    Column dictionary = column.getDictionary();
    boolean[] evaluated = new boolean[dictionary.getPositionCount()];
    boolean[] matches = new boolean[dictionary.getPositionCount()];
    for (int i = 0; i < column.getPositionCount(); i++) {
      int logicalPosition = resultOffset + i;
      if (!selection.isMarked(logicalPosition)) {
        continue;
      }
      int dictionaryIndex = column.getId(i);
      if (!evaluated[dictionaryIndex]) {
        evaluated[dictionaryIndex] = true;
        matches[dictionaryIndex] =
            (evaluateNulls || !dictionary.isNull(dictionaryIndex))
                && valuePredicate.test(dictionary, dictionaryIndex);
      }
      if (matches[dictionaryIndex]) {
        result.mark(logicalPosition);
      }
    }
  }

  @FunctionalInterface
  public interface ColumnValuePredicate {
    boolean test(Column column, int position);
  }

  @FunctionalInterface
  public interface RangeConsumer {
    void accept(int logicalOffset, int length);
  }

  @FunctionalInterface
  private interface PositionPredicate {
    boolean test(int position);
  }
}
