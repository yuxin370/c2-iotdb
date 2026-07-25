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

import org.apache.iotdb.calc.execution.aggregation.CompressedColumnAggregationUtils.NumericSummary;

import org.apache.tsfile.block.column.Column;
import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.read.common.block.column.DeltaEncodedColumn;
import org.apache.tsfile.read.common.block.column.DictionaryColumn;
import org.apache.tsfile.read.common.block.column.IntColumn;
import org.apache.tsfile.read.common.block.column.NullColumn;
import org.apache.tsfile.read.common.block.column.RunLengthEncodedColumn;
import org.apache.tsfile.read.common.block.column.SegmentedColumn;
import org.apache.tsfile.utils.BitMap;
import org.apache.tsfile.utils.BytesUtils;
import org.junit.Test;

import java.lang.reflect.Field;
import java.util.Optional;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertSame;

public class CompressedColumnAggregationUtilsTest {

  @Test
  public void testSegmentedRleAndDictionarySummary() {
    Column repeated =
        new RunLengthEncodedColumn(
            new IntColumn(1, Optional.empty(), new int[] {10}, TSDataType.INT32), 5);
    Column plain = new IntColumn(2, Optional.empty(), new int[] {1, 2}, TSDataType.INT32);
    Column dictionary =
        DictionaryColumn.create(
            4,
            new IntColumn(2, Optional.empty(), new int[] {3, 4}, TSDataType.INT32),
            new int[] {0, 0, 1, 0});
    Column column = new SegmentedColumn(TSDataType.INT32, repeated, plain, dictionary);

    NumericSummary summary = CompressedColumnAggregationUtils.summarize(column, TSDataType.INT32);

    assertEquals(11, summary.getCount());
    assertEquals(66, summary.getSum(), 0.0001);
    assertEquals(6, summary.getMean(), 0.0001);
    assertEquals(152, summary.getM2(), 0.0001);
    assertEquals(10, summary.getExtremeInt());
  }

  @Test
  public void testSelectedPositionsAndBitMap() {
    Column column =
        new SegmentedColumn(
            TSDataType.INT32,
            new RunLengthEncodedColumn(
                new IntColumn(1, Optional.empty(), new int[] {10}, TSDataType.INT32), 5),
            new IntColumn(4, Optional.empty(), new int[] {1, 2, 3, 4}, TSDataType.INT32));
    int[] positions = new int[] {1, 5, 8};

    NumericSummary positionsSummary =
        CompressedColumnAggregationUtils.summarize(
            column, TSDataType.INT32, column.getPositionCount(), positions, positions.length);
    BitMap bitMap = new BitMap(column.getPositionCount());
    for (int position : positions) {
      bitMap.mark(position);
    }
    NumericSummary bitMapSummary =
        CompressedColumnAggregationUtils.summarize(
            column, TSDataType.INT32, column.getPositionCount(), bitMap);

    for (NumericSummary summary : new NumericSummary[] {positionsSummary, bitMapSummary}) {
      assertEquals(3, summary.getCount());
      assertEquals(15, summary.getSum(), 0.0001);
      assertEquals(5, summary.getMean(), 0.0001);
      assertEquals(42, summary.getM2(), 0.0001);
      assertEquals(10, summary.getExtremeInt());
    }
  }

  @Test
  public void testDeltaSummary() {
    byte[] packedResiduals = new byte[1];
    BytesUtils.intToBytes(0, packedResiduals, 0, 2);
    BytesUtils.intToBytes(1, packedResiduals, 2, 2);
    BytesUtils.intToBytes(2, packedResiduals, 4, 2);
    Column column = DeltaEncodedColumn.createInt(TSDataType.INT32, 100, 4, 2, 3, packedResiduals);

    NumericSummary summary = CompressedColumnAggregationUtils.summarize(column, TSDataType.INT32);

    assertEquals(4, summary.getCount());
    assertEquals(428, summary.getSum(), 0.0001);
    assertEquals(107, summary.getMean(), 0.0001);
    assertEquals(126, summary.getM2(), 0.0001);
    assertEquals(115, summary.getExtremeInt());
  }

  @Test
  public void testDeltaPackSumForFullPackSlicePositionsAndBitMap() throws Exception {
    byte[] packedResiduals = new byte[1];
    BytesUtils.intToBytes(0, packedResiduals, 0, 2);
    BytesUtils.intToBytes(1, packedResiduals, 2, 2);
    BytesUtils.intToBytes(2, packedResiduals, 4, 2);
    Column column = DeltaEncodedColumn.createInt(TSDataType.INT32, 100, 4, 2, 3, packedResiduals);

    NumericSummary full =
        CompressedColumnAggregationUtils.summarizeSumAndCount(column, TSDataType.INT32);
    assertEquals(4, full.getCount());
    assertEquals(428, full.getSum(), 0);
    assertEquals(0, getCachedPosition((DeltaEncodedColumn) column));
    Object cachedSummary = getCachedSumSummary((DeltaEncodedColumn) column);
    CompressedColumnAggregationUtils.summarizeSumAndCount(column, TSDataType.INT32);
    org.junit.Assert.assertSame(cachedSummary, getCachedSumSummary((DeltaEncodedColumn) column));

    NumericSummary prefix =
        CompressedColumnAggregationUtils.summarizeSumAndCount(
            column, TSDataType.INT32, 3, (BitMap) null);
    assertEquals(3, prefix.getCount());
    assertEquals(313, prefix.getSum(), 0);

    NumericSummary region =
        CompressedColumnAggregationUtils.summarizeSumAndCount(
            column.getRegion(1, 2), TSDataType.INT32);
    assertEquals(2, region.getCount());
    assertEquals(213, region.getSum(), 0);

    int[] positions = new int[] {0, 2};
    NumericSummary selectedPositions =
        CompressedColumnAggregationUtils.summarizeSumAndCount(
            column, TSDataType.INT32, column.getPositionCount(), positions, positions.length);
    assertEquals(2, selectedPositions.getCount());
    assertEquals(209, selectedPositions.getSum(), 0);

    BitMap bitMap = new BitMap(column.getPositionCount());
    bitMap.mark(1);
    bitMap.mark(3);
    NumericSummary selectedBitMap =
        CompressedColumnAggregationUtils.summarizeSumAndCount(
            column, TSDataType.INT32, column.getPositionCount(), bitMap);
    assertEquals(2, selectedBitMap.getCount());
    assertEquals(219, selectedBitMap.getSum(), 0);
  }

  @Test
  public void testMonotonicDeltaDictionaryUsesSelectedPackSummary() throws Exception {
    byte[] packedResiduals = new byte[1];
    BytesUtils.intToBytes(0, packedResiduals, 0, 2);
    BytesUtils.intToBytes(1, packedResiduals, 2, 2);
    BytesUtils.intToBytes(2, packedResiduals, 4, 2);
    DeltaEncodedColumn delta =
        DeltaEncodedColumn.createInt(TSDataType.INT32, 100, 4, 2, 3, packedResiduals);
    int[] ids = new int[] {99, 0, 2, 99};
    Column filtered = DictionaryColumn.create(2, delta, ids, 1);
    assertSame(ids, ((DictionaryColumn) filtered).getRawIds());
    assertEquals(1, ((DictionaryColumn) filtered).getRawIdsOffset());

    NumericSummary first =
        CompressedColumnAggregationUtils.summarizeSumAndCount(filtered, TSDataType.INT32);
    assertEquals(2, first.getCount());
    assertEquals(209, first.getSum(), 0);
    assertEquals(0, getCachedPosition(delta));
    Object cachedSummary = getCachedSelectedSumSummary(delta);
    org.junit.Assert.assertNotNull(cachedSummary);

    CompressedColumnAggregationUtils.summarizeSumAndCount(filtered, TSDataType.INT32);
    org.junit.Assert.assertSame(cachedSummary, getCachedSelectedSumSummary(delta));
    assertEquals(0, getCachedPosition(delta));
  }

  @Test
  public void testDeltaPackSumFixedPointAndRawBitsFallback() throws Exception {
    byte[] packedResiduals = new byte[1];
    BytesUtils.intToBytes(0, packedResiduals, 0, 2);
    BytesUtils.intToBytes(1, packedResiduals, 2, 2);
    BytesUtils.intToBytes(2, packedResiduals, 4, 2);
    DeltaEncodedColumn fixedPoint =
        DeltaEncodedColumn.createInt(TSDataType.INT32, 100, 4, 2, 3, packedResiduals)
            .toFloatingPoint(TSDataType.FLOAT, 100, false);
    double expected = (double) 1.00F + 1.04F + 1.09F + 1.15F;
    NumericSummary fixedPointSummary =
        CompressedColumnAggregationUtils.summarizeSumAndCount(fixedPoint, TSDataType.FLOAT);
    assertEquals(4, fixedPointSummary.getCount());
    assertEquals(expected, fixedPointSummary.getSum(), 0);
    assertEquals(0, getCachedPosition(fixedPoint));

    DeltaEncodedColumn rawBits =
        DeltaEncodedColumn.createInt(
                TSDataType.INT32,
                Float.floatToRawIntBits(1.0F),
                Float.floatToRawIntBits(2.0F) - Float.floatToRawIntBits(1.0F),
                0,
                1,
                new byte[0])
            .toFloatingPoint(TSDataType.FLOAT, 1, true);
    NumericSummary rawBitsSummary =
        CompressedColumnAggregationUtils.summarizeSumAndCount(rawBits, TSDataType.FLOAT);
    assertEquals(2, rawBitsSummary.getCount());
    assertEquals(3, rawBitsSummary.getSum(), 0);
    assertEquals(1, getCachedPosition(rawBits));
  }

  private static int getCachedPosition(DeltaEncodedColumn column) throws Exception {
    Field field = DeltaEncodedColumn.class.getDeclaredField("cachedPosition");
    field.setAccessible(true);
    return field.getInt(column);
  }

  private static Object getCachedSumSummary(DeltaEncodedColumn column) throws Exception {
    Field field = DeltaEncodedColumn.class.getDeclaredField("cachedSumSummary");
    field.setAccessible(true);
    return field.get(column);
  }

  private static Object getCachedSelectedSumSummary(DeltaEncodedColumn column) throws Exception {
    Field field = DeltaEncodedColumn.class.getDeclaredField("cachedSelectedSumSummary");
    field.setAccessible(true);
    return field.get(column);
  }

  @Test
  public void testGenericTraversalAndNonNullCountUsePhysicalValues() {
    Column column =
        new SegmentedColumn(
            TSDataType.INT32,
            new RunLengthEncodedColumn(
                new IntColumn(1, Optional.empty(), new int[] {7}, TSDataType.INT32), 4),
            NullColumn.create(TSDataType.INT32, 3),
            DictionaryColumn.create(
                4,
                new IntColumn(2, Optional.empty(), new int[] {2, 9}, TSDataType.INT32),
                new int[] {0, 1, 0, 1}));

    assertEquals(8, CompressedColumnAggregationUtils.countNonNull(column));
    int[] physicalValues = new int[1];
    long[] logicalValues = new long[1];
    CompressedColumnAggregationUtils.forEachSelectedValue(
        column,
        (value, position, repetitions) -> {
          physicalValues[0]++;
          logicalValues[0] += repetitions;
        });
    assertEquals(3, physicalValues[0]);
    assertEquals(8, logicalValues[0]);

    int[] selectedPositions = new int[] {0, 2, 4, 7, 8};
    assertEquals(
        4,
        CompressedColumnAggregationUtils.countNonNull(
            column, column.getPositionCount(), selectedPositions, selectedPositions.length));
  }
}
