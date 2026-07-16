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

package org.apache.iotdb.calc.transformation.dag.column;

import org.apache.tsfile.block.column.Column;
import org.apache.tsfile.read.common.block.column.DictionaryColumn;
import org.apache.tsfile.read.common.block.column.RunLengthEncodedColumn;
import org.apache.tsfile.read.common.block.column.SegmentedColumn;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** Encoding-aware traversal shared by expression column transformers. */
public final class EncodedColumnTransformerUtils {

  private EncodedColumnTransformerUtils() {}

  @FunctionalInterface
  public interface UnaryTransform {
    Column apply(Column column);
  }

  @FunctionalInterface
  public interface BinaryTransform {
    Column apply(Column leftColumn, Column rightColumn, int positionCount);
  }

  @FunctionalInterface
  public interface ScalarTransform {
    Column apply(Column column, Column scalar, boolean scalarIsLeft);
  }

  public static Column transformUnary(Column column, UnaryTransform transform) {
    if (column instanceof SegmentedColumn) {
      SegmentedColumn segmentedColumn = (SegmentedColumn) column;
      List<Column> transformedSegments = new ArrayList<>(segmentedColumn.getSegmentCount());
      for (int i = 0; i < segmentedColumn.getSegmentCount(); i++) {
        transformedSegments.add(transformUnary(segmentedColumn.getSegment(i), transform));
      }
      return compose(transformedSegments);
    }
    if (column instanceof RunLengthEncodedColumn) {
      RunLengthEncodedColumn rleColumn = (RunLengthEncodedColumn) column;
      Column transformedValue = transformUnary(rleColumn.getValue(), transform);
      return new RunLengthEncodedColumn(transformedValue, column.getPositionCount());
    }
    if (column instanceof DictionaryColumn) {
      DictionaryColumn dictionaryColumn = (DictionaryColumn) column;
      Column transformedDictionary = transformUnary(dictionaryColumn.getDictionary(), transform);
      return dictionaryColumn.createProjection(transformedDictionary);
    }
    return transform.apply(column);
  }

  /**
   * Applies a binary transform between an encoded column and a single physical scalar value.
   * Traversal and temporary memory are proportional to physical segments and dictionary entries.
   */
  public static Column transformWithScalar(
      Column column, Column scalar, boolean scalarIsLeft, ScalarTransform transform) {
    if (scalar.getPositionCount() != 1) {
      throw new IllegalArgumentException("scalar must contain exactly one physical value");
    }
    if (column instanceof SegmentedColumn) {
      SegmentedColumn segmentedColumn = (SegmentedColumn) column;
      Column[] transformedSegments = new Column[segmentedColumn.getSegmentCount()];
      for (int i = 0; i < segmentedColumn.getSegmentCount(); i++) {
        transformedSegments[i] =
            transformWithScalar(segmentedColumn.getSegment(i), scalar, scalarIsLeft, transform);
      }
      return compose(transformedSegments);
    }
    if (column instanceof RunLengthEncodedColumn) {
      RunLengthEncodedColumn rleColumn = (RunLengthEncodedColumn) column;
      Column transformedValue =
          transformWithScalar(rleColumn.getValue(), scalar, scalarIsLeft, transform);
      return new RunLengthEncodedColumn(transformedValue, column.getPositionCount());
    }
    if (column instanceof DictionaryColumn) {
      DictionaryColumn dictionaryColumn = (DictionaryColumn) column;
      Column transformedDictionary =
          transformWithScalar(dictionaryColumn.getDictionary(), scalar, scalarIsLeft, transform);
      return dictionaryColumn.createProjection(transformedDictionary);
    }
    return transform.apply(column, scalar, scalarIsLeft);
  }

  public static Column transformBinary(
      Column leftColumn, Column rightColumn, int positionCount, BinaryTransform transform) {
    if (positionCount == 0) {
      return transform.apply(leftColumn, rightColumn, 0);
    }
    if (leftColumn instanceof SegmentedColumn || rightColumn instanceof SegmentedColumn) {
      return transformSegmented(leftColumn, rightColumn, positionCount, transform);
    }
    if (leftColumn instanceof RunLengthEncodedColumn
        && rightColumn instanceof RunLengthEncodedColumn) {
      Column transformedValue =
          transformBinary(
              ((RunLengthEncodedColumn) leftColumn).getValue(),
              ((RunLengthEncodedColumn) rightColumn).getValue(),
              1,
              transform);
      return new RunLengthEncodedColumn(transformedValue, positionCount);
    }
    if (leftColumn instanceof DictionaryColumn && rightColumn instanceof DictionaryColumn) {
      return transformDictionaries(
          (DictionaryColumn) leftColumn, (DictionaryColumn) rightColumn, positionCount, transform);
    }
    if (leftColumn instanceof RunLengthEncodedColumn && rightColumn instanceof DictionaryColumn) {
      DictionaryColumn dictionaryColumn = (DictionaryColumn) rightColumn;
      Column transformedDictionary =
          transformBinary(
              new RunLengthEncodedColumn(
                  ((RunLengthEncodedColumn) leftColumn).getValue(),
                  dictionaryColumn.getDictionary().getPositionCount()),
              dictionaryColumn.getDictionary(),
              dictionaryColumn.getDictionary().getPositionCount(),
              transform);
      return dictionaryColumn.createProjection(transformedDictionary);
    }
    if (leftColumn instanceof DictionaryColumn && rightColumn instanceof RunLengthEncodedColumn) {
      DictionaryColumn dictionaryColumn = (DictionaryColumn) leftColumn;
      Column transformedDictionary =
          transformBinary(
              dictionaryColumn.getDictionary(),
              new RunLengthEncodedColumn(
                  ((RunLengthEncodedColumn) rightColumn).getValue(),
                  dictionaryColumn.getDictionary().getPositionCount()),
              dictionaryColumn.getDictionary().getPositionCount(),
              transform);
      return dictionaryColumn.createProjection(transformedDictionary);
    }
    return transform.apply(leftColumn, rightColumn, positionCount);
  }

  private static Column transformDictionaries(
      DictionaryColumn leftColumn,
      DictionaryColumn rightColumn,
      int positionCount,
      BinaryTransform transform) {
    int[] resultIds = new int[positionCount];
    long[] uniquePairs = new long[Math.min(positionCount, 16)];
    Map<Long, Integer> pairIds = new HashMap<>();
    int pairCount = 0;
    for (int i = 0; i < positionCount; i++) {
      int leftId = leftColumn.getId(i);
      int rightId = rightColumn.getId(i);
      long pairKey = ((long) leftId << Integer.SIZE) | (rightId & 0xFFFFFFFFL);
      Integer pairId = pairIds.get(pairKey);
      if (pairId == null) {
        if (pairCount == uniquePairs.length) {
          uniquePairs = Arrays.copyOf(uniquePairs, Math.min(positionCount, pairCount * 2));
        }
        pairId = pairCount++;
        pairIds.put(pairKey, pairId);
        uniquePairs[pairId] = pairKey;
      }
      resultIds[i] = pairId;
    }
    if (pairCount == positionCount) {
      return transform.apply(leftColumn, rightColumn, positionCount);
    }

    int[] leftDictionaryIds = new int[pairCount];
    int[] rightDictionaryIds = new int[pairCount];
    for (int i = 0; i < pairCount; i++) {
      leftDictionaryIds[i] = (int) (uniquePairs[i] >>> Integer.SIZE);
      rightDictionaryIds[i] = (int) uniquePairs[i];
    }
    Column leftDictionary =
        leftColumn.getDictionary().getPositions(leftDictionaryIds, 0, pairCount);
    Column rightDictionary =
        rightColumn.getDictionary().getPositions(rightDictionaryIds, 0, pairCount);
    Column transformedDictionary =
        transformBinary(leftDictionary, rightDictionary, pairCount, transform);
    return DictionaryColumn.create(positionCount, transformedDictionary, resultIds);
  }

  public static boolean areAllSelected(boolean[] selection, int positionCount) {
    for (int i = 0; i < positionCount; i++) {
      if (!selection[i]) {
        return false;
      }
    }
    return true;
  }

  private static Column transformSegmented(
      Column leftColumn, Column rightColumn, int positionCount, BinaryTransform transform) {
    SegmentedColumn leftSegmented =
        leftColumn instanceof SegmentedColumn ? (SegmentedColumn) leftColumn : null;
    SegmentedColumn rightSegmented =
        rightColumn instanceof SegmentedColumn ? (SegmentedColumn) rightColumn : null;
    List<Column> transformedSegments = new ArrayList<>();
    int leftSegmentIndex = 0;
    int rightSegmentIndex = 0;
    int position = 0;
    while (position < positionCount) {
      int leftEnd =
          leftSegmented == null
              ? positionCount
              : Math.min(positionCount, leftSegmented.getSegmentOffset(leftSegmentIndex + 1));
      int rightEnd =
          rightSegmented == null
              ? positionCount
              : Math.min(positionCount, rightSegmented.getSegmentOffset(rightSegmentIndex + 1));
      int length = Math.min(leftEnd, rightEnd) - position;
      Column leftRegion =
          leftSegmented == null
              ? leftColumn.getRegion(position, length)
              : leftSegmented
                  .getSegment(leftSegmentIndex)
                  .getRegion(position - leftSegmented.getSegmentOffset(leftSegmentIndex), length);
      Column rightRegion =
          rightSegmented == null
              ? rightColumn.getRegion(position, length)
              : rightSegmented
                  .getSegment(rightSegmentIndex)
                  .getRegion(position - rightSegmented.getSegmentOffset(rightSegmentIndex), length);
      transformedSegments.add(transformBinary(leftRegion, rightRegion, length, transform));
      position += length;
      if (leftSegmented != null && position == leftEnd) {
        leftSegmentIndex++;
      }
      if (rightSegmented != null && position == rightEnd) {
        rightSegmentIndex++;
      }
    }
    return compose(transformedSegments);
  }

  private static Column compose(List<Column> segments) {
    if (segments.size() == 1) {
      return segments.get(0);
    }
    return new SegmentedColumn(
        segments.get(0).getDataType(), segments.toArray(new Column[segments.size()]));
  }

  private static Column compose(Column[] segments) {
    if (segments.length == 1) {
      return segments[0];
    }
    return new SegmentedColumn(segments[0].getDataType(), segments);
  }
}
