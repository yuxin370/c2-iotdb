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
import org.apache.tsfile.read.common.block.column.DictionaryColumn;
import org.apache.tsfile.read.common.block.column.RunLengthEncodedColumn;
import org.apache.tsfile.read.common.block.column.SegmentedColumn;

/** Evaluates a value predicate once per reusable physical value in an encoded column. */
public final class EncodedColumnFilterUtils {

  private EncodedColumnFilterUtils() {}

  public static boolean isReusableEncoding(Column column) {
    return column instanceof RunLengthEncodedColumn
        || column instanceof DictionaryColumn
        || column instanceof SegmentedColumn;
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

  @FunctionalInterface
  public interface ColumnValuePredicate {
    boolean test(Column column, int position);
  }
}
