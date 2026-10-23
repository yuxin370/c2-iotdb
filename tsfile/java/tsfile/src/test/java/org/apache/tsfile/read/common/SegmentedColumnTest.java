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
import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.read.common.block.column.DictionaryColumn;
import org.apache.tsfile.read.common.block.column.IntColumnBuilder;
import org.apache.tsfile.read.common.block.column.NullColumn;
import org.apache.tsfile.read.common.block.column.RunLengthEncodedColumn;
import org.apache.tsfile.read.common.block.column.SegmentedColumn;
import org.apache.tsfile.read.common.block.column.SegmentedColumnBuilder;

import org.junit.Assert;
import org.junit.Test;

public class SegmentedColumnTest {

  @Test
  public void testBuildAndAccessSegments() {
    SegmentedColumn column = createColumn();

    Assert.assertEquals(TSDataType.INT32, column.getDataType());
    Assert.assertEquals(9, column.getPositionCount());
    Assert.assertEquals(4, column.getSegmentCount());
    Assert.assertArrayEquals(new int[] {0, 2, 6, 8, 9}, segmentOffsets(column));
    Assert.assertArrayEquals(new int[] {1, 2, 7, 7, 7, 7, 0, 0, 9}, column.getInts());
    assertValues(column, new Integer[] {1, 2, 7, 7, 7, 7, null, null, 9});
  }

  @Test
  public void testQueryLocalCursorHandlesSequentialRandomAndLayoutChanges() {
    SegmentedColumn column = createColumn();
    SegmentedColumn.Cursor cursor = column.cursor();

    Assert.assertEquals(0, cursor.locate(0));
    Assert.assertEquals(0, cursor.locate(1));
    Assert.assertEquals(1, cursor.locate(2));
    Assert.assertEquals(1, cursor.locate(5));
    Assert.assertEquals(2, cursor.locate(6));
    Assert.assertEquals(3, cursor.locate(8));
    Assert.assertEquals(0, cursor.locate(1));
    Assert.assertEquals(1, cursor.offsetInSegment(3));
    Assert.assertFalse(cursor.isNull(5));
    Assert.assertTrue(cursor.isNull(6));
    Assert.assertTrue(cursor.isNull(7));
    Assert.assertFalse(cursor.isNull(1));

    column.reverse();
    Assert.assertEquals(0, cursor.locate(0));
    Assert.assertEquals(3, cursor.locate(8));
    Assert.assertTrue(cursor.isNull(1));
    Assert.assertFalse(cursor.isNull(8));

    SegmentedColumn boundaryColumn =
        new SegmentedColumn(
            TSDataType.INT32,
            new RunLengthEncodedColumn(singleIntColumn(1), 1024),
            NullColumn.create(TSDataType.INT32, 3),
            new RunLengthEncodedColumn(singleIntColumn(2), 1024));
    SegmentedColumn.Cursor boundaryCursor = boundaryColumn.cursor();
    Assert.assertFalse(boundaryCursor.isNull(1023));
    Assert.assertTrue(boundaryCursor.isNull(1024));
    Assert.assertTrue(boundaryCursor.isNull(1026));
    Assert.assertFalse(boundaryCursor.isNull(1027));
    Assert.assertFalse(boundaryCursor.isNull(0));
  }

  @Test
  public void testHintIndexAblationRetainsResultsAndCountsTraversalWork() {
    SegmentedColumn column = createColumn();
    SegmentedColumn.Cursor hinted = column.cursor(true);
    SegmentedColumn.Cursor restartFromBeginning = column.cursor(false);
    int[] positions = {0, 1, 2, 5, 6, 8};

    for (int position : positions) {
      Assert.assertEquals(hinted.locate(position), restartFromBeginning.locate(position));
    }

    Assert.assertTrue(hinted.isHintIndexEnabled());
    Assert.assertFalse(restartFromBeginning.isHintIndexEnabled());
    Assert.assertEquals(positions.length, hinted.getLookupCount());
    Assert.assertEquals(positions.length, restartFromBeginning.getLookupCount());
    Assert.assertTrue(hinted.getTraversalSteps() < restartFromBeginning.getTraversalSteps());
  }

  @Test
  public void testRegionAndPositionSelectionPreserveSegments() {
    SegmentedColumn column = createColumn();

    Column region = column.getRegion(1, 7);
    Assert.assertTrue(region instanceof SegmentedColumn);
    Assert.assertEquals(3, ((SegmentedColumn) region).getSegmentCount());
    assertValues(region, new Integer[] {2, 7, 7, 7, 7, null, null});

    Column regionCopy = column.getRegionCopy(1, 7);
    assertValues(regionCopy, new Integer[] {2, 7, 7, 7, 7, null, null});

    int[] positions = {8, 2, 4, 1, 6};
    Column selected = column.getPositions(positions, 0, positions.length);
    Assert.assertTrue(selected instanceof SegmentedColumn);
    assertValues(selected, new Integer[] {9, 7, 7, 2, null});

    Column selectedCopy = column.copyPositions(positions, 0, positions.length);
    assertValues(selectedCopy, new Integer[] {9, 7, 7, 2, null});
  }

  @Test
  public void testReverseNullAndPositionCountMutation() {
    SegmentedColumn reversed = createColumn();
    reversed.reverse();
    assertValues(reversed, new Integer[] {9, null, null, 7, 7, 7, 7, 2, 1});

    SegmentedColumn withNulls = createColumn();
    withNulls.setNull(1, 6);
    assertValues(withNulls, new Integer[] {1, null, null, null, null, null, null, null, 9});

    withNulls.setPositionCount(4);
    assertValues(withNulls, new Integer[] {1, null, null, null});

    withNulls.setPositionCount(6);
    assertValues(withNulls, new Integer[] {1, null, null, null, null, null});
  }

  @Test
  public void testAdjacentRunAndNullSegmentsAreCoalesced() {
    Column value = singleIntColumn(7);
    RunLengthEncodedColumn run = new RunLengthEncodedColumn(value, 4);
    SegmentedColumnBuilder builder = new SegmentedColumnBuilder(null, 8, TSDataType.INT32);

    for (int i = 0; i < run.getPositionCount(); i++) {
      builder.appendSegment(run.getRegion(i, 1));
    }
    Column result = builder.build();
    Assert.assertTrue(result instanceof RunLengthEncodedColumn);
    Assert.assertSame(value, ((RunLengthEncodedColumn) result).getValue());
    assertValues(result, new Integer[] {7, 7, 7, 7});

    builder = new SegmentedColumnBuilder(null, 8, TSDataType.INT32);
    builder.appendSegment(NullColumn.create(TSDataType.INT32, 1));
    builder.appendSegment(NullColumn.create(TSDataType.INT32, 2));
    result = builder.build();
    Assert.assertTrue(result instanceof RunLengthEncodedColumn);
    assertValues(result, new Integer[] {null, null, null});
  }

  @Test
  public void testNonCoalescibleSingleRowsAndSparseSelectionsUseScalarBuilder() {
    IntColumnBuilder sourceBuilder = new IntColumnBuilder(null, 4);
    sourceBuilder.writeInt(10);
    sourceBuilder.writeInt(20);
    sourceBuilder.writeInt(30);
    sourceBuilder.writeInt(40);
    Column source = sourceBuilder.build();

    SegmentedColumnBuilder builder = new SegmentedColumnBuilder(null, 4, TSDataType.INT32);
    for (int i = 0; i < source.getPositionCount(); i++) {
      builder.appendSegment(source.getRegion(i, 1));
    }
    Column result = builder.build();
    Assert.assertFalse(result instanceof SegmentedColumn);
    assertValues(result, new Integer[] {10, 20, 30, 40});

    Column dictionary = DictionaryColumn.create(4, source, new int[] {3, 2, 1, 0});
    builder = new SegmentedColumnBuilder(null, 4, TSDataType.INT32);
    for (int i = 0; i < dictionary.getPositionCount(); i++) {
      builder.appendSegment(dictionary.getRegion(i, 1));
    }
    result = builder.build();
    Assert.assertFalse(result instanceof SegmentedColumn);
    assertValues(result, new Integer[] {40, 30, 20, 10});

    builder = new SegmentedColumnBuilder(null, 3, TSDataType.INT32);
    builder.appendPositions(source, new int[] {3, 1, 2}, 0, 3);
    result = builder.build();
    Assert.assertFalse(result instanceof SegmentedColumn);
    assertValues(result, new Integer[] {40, 20, 30});
  }

  @Test
  public void testAppendRangeAcrossPatternsAndDictionaryProjectionReuse() {
    Column repeated = new RunLengthEncodedColumn(singleIntColumn(7), 8);
    IntColumnBuilder tailBuilder = new IntColumnBuilder(null, 4);
    tailBuilder.writeInt(10);
    tailBuilder.writeInt(20);
    tailBuilder.writeInt(30);
    tailBuilder.writeInt(40);
    Column source = new SegmentedColumn(TSDataType.INT32, repeated, tailBuilder.build());

    SegmentedColumnBuilder builder = new SegmentedColumnBuilder(null, 8, TSDataType.INT32);
    builder.appendRange(source, 5, 6);
    builder.appendNulls(2);
    Column result = builder.build();
    Assert.assertTrue(result instanceof SegmentedColumn);
    assertValues(result, new Integer[] {7, 7, 7, 10, 20, 30, null, null});

    int[] ids = new int[] {1, 0, 1, 1, 0};
    Column dictionary = DictionaryColumn.create(5, tailBuilder.build().getRegion(0, 2), ids);
    DictionaryColumn dictionaryColumn = (DictionaryColumn) dictionary.getRegion(1, 4);
    IntColumnBuilder projectedDictionaryBuilder = new IntColumnBuilder(null, 2);
    projectedDictionaryBuilder.writeInt(11);
    projectedDictionaryBuilder.writeInt(21);
    Column projection = dictionaryColumn.createProjection(projectedDictionaryBuilder.build());

    Assert.assertTrue(projection instanceof DictionaryColumn);
    Assert.assertSame(ids, ((DictionaryColumn) projection).getRawIds());
    Assert.assertEquals(1, ((DictionaryColumn) projection).getRawIdsOffset());
    assertValues(projection, new Integer[] {11, 21, 21, 11});

    builder = new SegmentedColumnBuilder(null, dictionary.getPositionCount(), TSDataType.INT32);
    for (int position = 0; position < dictionary.getPositionCount(); position++) {
      builder.appendRange(dictionary, position, 1);
    }
    Column coalesced = builder.build();
    Assert.assertTrue(coalesced instanceof DictionaryColumn);
    Assert.assertSame(
        ((DictionaryColumn) dictionary).getRawIds(), ((DictionaryColumn) coalesced).getRawIds());
    assertValues(coalesced, new Integer[] {20, 10, 20, 20, 10});
  }

  private static SegmentedColumn createColumn() {
    SegmentedColumnBuilder builder = new SegmentedColumnBuilder(null, 4, TSDataType.INT32);
    builder.writeInt(1);
    builder.writeInt(2);
    builder.appendRepeatedValue(singleIntColumn(7), 4);
    builder.appendNulls(2);
    builder.writeInt(9);
    return (SegmentedColumn) builder.build();
  }

  private static Column singleIntColumn(int value) {
    IntColumnBuilder builder = new IntColumnBuilder(null, 1);
    builder.writeInt(value);
    return builder.build();
  }

  private static int[] segmentOffsets(SegmentedColumn column) {
    int[] offsets = new int[column.getSegmentCount() + 1];
    for (int i = 0; i < offsets.length; i++) {
      offsets[i] = column.getSegmentOffset(i);
    }
    return offsets;
  }

  private static void assertValues(Column column, Integer[] expectedValues) {
    Assert.assertEquals(expectedValues.length, column.getPositionCount());
    for (int i = 0; i < expectedValues.length; i++) {
      if (expectedValues[i] == null) {
        Assert.assertTrue(column.isNull(i));
      } else {
        Assert.assertFalse(column.isNull(i));
        Assert.assertEquals(expectedValues[i].intValue(), column.getInt(i));
      }
    }
  }
}
