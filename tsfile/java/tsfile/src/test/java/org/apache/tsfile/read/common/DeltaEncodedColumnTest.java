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

package org.apache.tsfile.read.common;

import org.apache.tsfile.block.column.Column;
import org.apache.tsfile.block.column.ColumnEncoding;
import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.read.common.block.column.ColumnEncoder;
import org.apache.tsfile.read.common.block.column.ColumnEncoderFactory;
import org.apache.tsfile.read.common.block.column.DeltaEncodedColumn;
import org.apache.tsfile.read.common.block.column.DeltaEncodedColumn.SumCalculation;
import org.apache.tsfile.read.common.block.column.DeltaEncodedColumn.SumSummary;
import org.apache.tsfile.read.common.block.column.DictionaryColumn;
import org.apache.tsfile.read.common.block.column.FloatColumn;
import org.apache.tsfile.read.common.block.column.IntColumn;
import org.apache.tsfile.utils.BytesUtils;

import org.junit.Assert;
import org.junit.Test;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.Optional;

public class DeltaEncodedColumnTest {

  @Test
  public void testAccessRegionsSelectionsAndReverse() {
    DeltaEncodedColumn column = createColumn();
    Assert.assertEquals(ColumnEncoding.DELTA, column.getEncoding());
    assertValues(column, 100, 104, 109, 115);

    Column region = column.getRegion(1, 2);
    Assert.assertEquals(ColumnEncoding.DELTA, region.getEncoding());
    assertValues(region, 104, 109);

    int[] positions = new int[] {99, 3, 1, 2};
    Column selected = column.getPositions(positions, 1, 3);
    Assert.assertEquals(ColumnEncoding.DICTIONARY, selected.getEncoding());
    Assert.assertSame(positions, ((DictionaryColumn) selected).getRawIds());
    Assert.assertEquals(1, ((DictionaryColumn) selected).getRawIdsOffset());
    assertValues(selected, 115, 104, 109);

    column.reverse();
    assertValues(column, 115, 109, 104, 100);
    column.setPositionCount(3);
    assertValues(column, 115, 109, 104);
  }

  @Test
  public void testSerdePreservesRegion() throws IOException {
    Column input = createColumn().getRegion(1, 2);
    ColumnEncoder encoder = ColumnEncoderFactory.get(ColumnEncoding.DELTA);
    ByteArrayOutputStream output = new ByteArrayOutputStream();
    encoder.writeColumn(new DataOutputStream(output), input);

    Column decoded =
        encoder.readColumn(
            ByteBuffer.wrap(output.toByteArray()), TSDataType.INT32, input.getPositionCount());
    Assert.assertEquals(ColumnEncoding.DELTA, decoded.getEncoding());
    assertValues(decoded, 104, 109);
  }

  @Test
  public void testFloatingPointViewSerde() throws IOException {
    Column input = createColumn().toFloatingPoint(TSDataType.FLOAT, 100, false);
    ColumnEncoder encoder = ColumnEncoderFactory.get(ColumnEncoding.DELTA);
    ByteArrayOutputStream output = new ByteArrayOutputStream();
    encoder.writeColumn(new DataOutputStream(output), input);

    Column decoded =
        encoder.readColumn(
            ByteBuffer.wrap(output.toByteArray()), TSDataType.FLOAT, input.getPositionCount());
    Assert.assertEquals(ColumnEncoding.DELTA, decoded.getEncoding());
    Assert.assertEquals(TSDataType.FLOAT, decoded.getDataType());
    Assert.assertEquals(1.00F, decoded.getFloat(0), 0.0001F);
    Assert.assertEquals(1.04F, decoded.getFloat(1), 0.0001F);
    Assert.assertEquals(1.09F, decoded.getFloat(2), 0.0001F);
    Assert.assertEquals(1.15F, decoded.getFloat(3), 0.0001F);
  }

  @Test
  public void testDoubleViewReverseUsesEncodedLongPayload() {
    byte[] packedResiduals = new byte[1];
    BytesUtils.longToBytes(0, packedResiduals, 0, 2);
    BytesUtils.longToBytes(1, packedResiduals, 2, 2);
    BytesUtils.longToBytes(2, packedResiduals, 4, 2);
    DeltaEncodedColumn column =
        DeltaEncodedColumn.createLong(TSDataType.INT64, 100, 4, 2, 3, packedResiduals)
            .toFloatingPoint(TSDataType.DOUBLE, 100, false);

    column.reverse();

    Assert.assertEquals(1.15, column.getDouble(0), 0.0001);
    Assert.assertEquals(1.09, column.getDouble(1), 0.0001);
    Assert.assertEquals(1.04, column.getDouble(2), 0.0001);
    Assert.assertEquals(1.00, column.getDouble(3), 0.0001);
  }

  @Test
  public void testIntegerPayloadCanBackNumericDoubleView() {
    DeltaEncodedColumn column = createColumn().toFloatingPoint(TSDataType.DOUBLE, 1, false);
    Assert.assertEquals(ColumnEncoding.DELTA, column.getEncoding());
    Assert.assertEquals(TSDataType.DOUBLE, column.getDataType());
    Assert.assertArrayEquals(new double[] {100, 104, 109, 115}, column.getDoubles(), 0);
  }

  @Test
  public void testShiftedFirstValueRetainsPackedDeltas() {
    DeltaEncodedColumn region = (DeltaEncodedColumn) createColumn().getRegion(1, 2);
    DeltaEncodedColumn shifted =
        region
            .withShiftedFirstValue(new IntColumn(1, Optional.empty(), new int[] {204}))
            .orElseThrow(AssertionError::new);
    Assert.assertEquals(ColumnEncoding.DELTA, shifted.getEncoding());
    assertValues(shifted, 204, 209);

    DeltaEncodedColumn floatingPoint = createColumn().toFloatingPoint(TSDataType.FLOAT, 100, false);
    DeltaEncodedColumn shiftedFloatingPoint =
        floatingPoint
            .withShiftedFirstValue(new FloatColumn(1, Optional.empty(), new float[] {2.0F}))
            .orElseThrow(AssertionError::new);
    Assert.assertEquals(2.0F, shiftedFloatingPoint.getFloat(0), 0.0001F);
    Assert.assertEquals(2.04F, shiftedFloatingPoint.getFloat(1), 0.0001F);

    Assert.assertFalse(
        createColumn()
            .toFloatingPoint(TSDataType.FLOAT, 1, true)
            .withShiftedFirstValue(new FloatColumn(1, Optional.empty(), new float[] {1.0F}))
            .isPresent());
  }

  @Test
  public void testNegatedDeltasRetainPackedPayloadAndSerde() throws IOException {
    DeltaEncodedColumn region = (DeltaEncodedColumn) createColumn().getRegion(1, 2);
    DeltaEncodedColumn negated =
        region
            .withNegatedDeltasAndFirstValue(new IntColumn(1, Optional.empty(), new int[] {1000}))
            .orElseThrow(AssertionError::new);
    assertValues(negated, 1000, 995);

    ColumnEncoder encoder = ColumnEncoderFactory.get(ColumnEncoding.DELTA);
    ByteArrayOutputStream output = new ByteArrayOutputStream();
    encoder.writeColumn(new DataOutputStream(output), negated);
    Column decoded =
        encoder.readColumn(
            ByteBuffer.wrap(output.toByteArray()), TSDataType.INT32, negated.getPositionCount());
    Assert.assertEquals(ColumnEncoding.DELTA, decoded.getEncoding());
    assertValues(decoded, 1000, 995);

    DeltaEncodedColumn restored =
        ((DeltaEncodedColumn) decoded)
            .withNegatedDeltasAndFirstValue(new IntColumn(1, Optional.empty(), new int[] {2000}))
            .orElseThrow(AssertionError::new);
    assertValues(restored, 2000, 2005);
  }

  @Test
  public void testPackSumFormulaForFullPackSliceAndSelection() {
    DeltaEncodedColumn column = createColumn();

    SumSummary full = column.getSumSummary().orElseThrow(AssertionError::new);
    Assert.assertEquals(4, full.getCount());
    Assert.assertEquals(428, full.getSum(), 0);
    Assert.assertEquals(SumCalculation.PACK_FORMULA, full.getCalculation());
    Assert.assertSame(full, column.getSumSummary().orElseThrow(AssertionError::new));

    SumSummary slice = column.getSumSummary(1, 2).orElseThrow(AssertionError::new);
    Assert.assertEquals(2, slice.getCount());
    Assert.assertEquals(213, slice.getSum(), 0);
    Assert.assertEquals(SumCalculation.PACK_FORMULA, slice.getCalculation());

    DeltaEncodedColumn region = (DeltaEncodedColumn) column.getRegion(1, 2);
    Assert.assertEquals(213, region.getSumSummary().orElseThrow(AssertionError::new).getSum(), 0);

    int[] selectedPositions = new int[] {0, 2};
    SumSummary selected =
        column.getSumSummary(selectedPositions, 2).orElseThrow(AssertionError::new);
    Assert.assertEquals(2, selected.getCount());
    Assert.assertEquals(209, selected.getSum(), 0);
    Assert.assertEquals(SumCalculation.PACK_FORMULA, selected.getCalculation());
    Assert.assertSame(
        selected, column.getSumSummary(selectedPositions, 2).orElseThrow(AssertionError::new));

    int[] selectedWindow = new int[] {99, 0, 2, 99};
    SumSummary selectedFromWindow =
        column.getSumSummary(selectedWindow, 1, 2).orElseThrow(AssertionError::new);
    Assert.assertEquals(209, selectedFromWindow.getSum(), 0);
    Assert.assertSame(
        selectedFromWindow,
        column.getSumSummary(selectedWindow, 1, 2).orElseThrow(AssertionError::new));

    DeltaEncodedColumn negated =
        ((DeltaEncodedColumn) column.getRegion(1, 2))
            .withNegatedDeltasAndFirstValue(new IntColumn(1, Optional.empty(), new int[] {1000}))
            .orElseThrow(AssertionError::new);
    Assert.assertEquals(1995, negated.getSumSummary().orElseThrow(AssertionError::new).getSum(), 0);

    byte[] longResiduals = new byte[1];
    BytesUtils.longToBytes(0, longResiduals, 0, 2);
    BytesUtils.longToBytes(1, longResiduals, 2, 2);
    BytesUtils.longToBytes(2, longResiduals, 4, 2);
    DeltaEncodedColumn longColumn =
        DeltaEncodedColumn.createLong(TSDataType.INT64, 100, 4, 2, 3, longResiduals);
    Assert.assertEquals(
        428, longColumn.getSumSummary().orElseThrow(AssertionError::new).getSum(), 0);
  }

  @Test
  public void testFixedPointSummaryPreservesDecodedFloatingPointRounding() {
    DeltaEncodedColumn column = createColumn().toFloatingPoint(TSDataType.FLOAT, 100, false);
    double expected = 0;
    for (int i = 0; i < column.getPositionCount(); i++) {
      expected += column.getFloat(i);
    }

    SumSummary summary = column.getSumSummary().orElseThrow(AssertionError::new);
    Assert.assertEquals(column.getPositionCount(), summary.getCount());
    Assert.assertEquals(expected, summary.getSum(), 0);
    Assert.assertEquals(SumCalculation.FIXED_POINT_VALUE_SCAN, summary.getCalculation());

    byte[] longResiduals = new byte[1];
    BytesUtils.longToBytes(0, longResiduals, 0, 2);
    BytesUtils.longToBytes(1, longResiduals, 2, 2);
    BytesUtils.longToBytes(2, longResiduals, 4, 2);
    DeltaEncodedColumn doubleColumn =
        DeltaEncodedColumn.createLong(TSDataType.INT64, 100, 4, 2, 3, longResiduals)
            .toFloatingPoint(TSDataType.DOUBLE, 100, false);
    double expectedDouble = 0;
    for (int i = 0; i < doubleColumn.getPositionCount(); i++) {
      expectedDouble += doubleColumn.getDouble(i);
    }
    SumSummary doubleSummary = doubleColumn.getSumSummary().orElseThrow(AssertionError::new);
    Assert.assertEquals(expectedDouble, doubleSummary.getSum(), 0);
    Assert.assertEquals(SumCalculation.FIXED_POINT_VALUE_SCAN, doubleSummary.getCalculation());

    Assert.assertFalse(
        createColumn().toFloatingPoint(TSDataType.FLOAT, 1, true).getSumSummary().isPresent());
  }

  @Test
  public void testPackSumFallsBackWhenPrimitiveRecurrenceOverflows() {
    DeltaEncodedColumn column =
        DeltaEncodedColumn.createInt(TSDataType.INT32, Integer.MAX_VALUE, 1, 0, 1, new byte[0]);

    SumSummary summary = column.getSumSummary().orElseThrow(AssertionError::new);
    Assert.assertEquals(2, summary.getCount());
    Assert.assertEquals(-1, summary.getSum(), 0);
    Assert.assertEquals(SumCalculation.OVERFLOW_SAFE_VALUE_SCAN, summary.getCalculation());
  }

  private static DeltaEncodedColumn createColumn() {
    byte[] packedResiduals = new byte[1];
    BytesUtils.intToBytes(0, packedResiduals, 0, 2);
    BytesUtils.intToBytes(1, packedResiduals, 2, 2);
    BytesUtils.intToBytes(2, packedResiduals, 4, 2);
    return DeltaEncodedColumn.createInt(TSDataType.INT32, 100, 4, 2, 3, packedResiduals);
  }

  private static void assertValues(Column column, int... expected) {
    Assert.assertEquals(expected.length, column.getPositionCount());
    for (int i = 0; i < expected.length; i++) {
      Assert.assertEquals(expected[i], column.getInt(i));
    }
  }
}
