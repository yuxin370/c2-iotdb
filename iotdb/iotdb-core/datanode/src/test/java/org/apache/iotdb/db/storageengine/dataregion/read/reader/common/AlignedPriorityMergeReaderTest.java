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
package org.apache.iotdb.db.storageengine.dataregion.read.reader.common;

import org.apache.tsfile.block.column.Column;
import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.read.TimeValuePair;
import org.apache.tsfile.read.common.block.TsBlock;
import org.apache.tsfile.read.common.block.TsBlockBuilder;
import org.apache.tsfile.read.common.block.column.FloatColumn;
import org.apache.tsfile.read.common.block.column.IntColumn;
import org.apache.tsfile.read.common.block.column.RunLengthEncodedColumn;
import org.apache.tsfile.read.common.block.column.SegmentedColumn;
import org.apache.tsfile.read.common.block.column.SegmentedColumnBuilder;
import org.apache.tsfile.read.common.block.column.TimeColumn;
import org.apache.tsfile.read.common.block.column.TsBlockSerde;
import org.apache.tsfile.utils.TsPrimitiveType;
import org.apache.tsfile.utils.TsPrimitiveType.TsInt;
import org.apache.tsfile.utils.TsPrimitiveType.TsVector;
import org.junit.Test;

import java.io.IOException;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class AlignedPriorityMergeReaderTest {

  private static final List<TSDataType> TYPES = Arrays.asList(TSDataType.INT32, TSDataType.INT32);

  @Test
  public void testSharedOutputOutlivesReaderAndCopiesCanBeMutated() throws IOException {
    float[] values = new float[4096];
    for (int i = 0; i < 8; i++) values[i] = i + 10;
    Column backing = new FloatColumn(8, Optional.empty(), values);
    Column source = new SegmentedColumn(TSDataType.FLOAT, backing);
    PriorityMergeReader reader = new AlignedPriorityMergeReader();
    reader.addAlignedTsBlock(
        new TsBlock(new TimeColumn(8, new long[] {0, 1, 2, 3, 4, 5, 6, 7}), new Column[] {source}),
        priority(1),
        7,
        java.util.Collections.singletonList(TSDataType.FLOAT));
    TsBlock[] output = new TsBlock[2];
    for (int b = 0; b < output.length; b++) {
      TsBlockBuilder builder =
          new TsBlockBuilder(java.util.Collections.singletonList(TSDataType.FLOAT));
      builder.enableSegmentedColumnBuilder(0);
      for (int i = 0; i < 4; i++) assertTrue(reader.appendNextAlignedRow(builder));
      reader.flushAlignedRows(builder);
      output[b] = builder.build();
    }
    assertEquals(0, reader.getUsedMemorySize());
    reader.close();
    for (int b = 0; b < output.length; b++) {
      Column column = output[b].getColumn(0);
      assertTrue(column.getRetainedSizeInBytes() >= backing.getRetainedSizeInBytes());
      for (int i = 0; i < 4; i++) assertEquals(10 + b * 4 + i, column.getFloat(i), 0);
      // getRegion shares storage. Mutating consumers must use the existing copy API.
      Column copy = column.getRegionCopy(0, column.getPositionCount());
      copy.reverse();
      copy.setNull(0, 1);
      copy.setPositionCount(2);
      assertFalse(column.isNull(0));
      assertEquals(4, column.getPositionCount());
      assertEquals(10 + b * 4, column.getFloat(0), 0);
    }
    assertEquals(14, output[1].getColumn(0).getFloat(0), 0);
  }

  @Test
  public void testAccumulatedMixedColumnsFlushBeforeScalarConflict() throws IOException {
    PriorityMergeReader reader = new AlignedPriorityMergeReader();
    TsBlock source =
        block(
            new long[] {1, 2, 3, 4, 5},
            new Integer[] {10, 11, null, 13, 14},
            new Integer[] {7, 7, 7, 7, 7});
    source.getValueColumns()[0] =
        new IntColumn(
            5,
            Optional.of(new boolean[] {false, false, true, false, false}),
            new int[] {10, 11, 0, 13, 14});
    reader.addAlignedTsBlock(source, priority(1), 5, TYPES);
    TsBlock replacement = block(new long[] {4}, new Integer[] {40}, new Integer[] {null});
    reader.addReader(replacement.getTsBlockAlignedRowIterator(), priority(2), 4);
    TsBlockBuilder builder = encodedBuilder();
    while (reader.hasNextTimeValuePair()) {
      if (!reader.appendNextAlignedRow(builder)) appendRow(reader.nextTimeValuePair(), builder);
    }
    reader.flushAlignedRows(builder);
    TsBlock result = builder.build();
    assertEquals(5, result.getPositionCount());
    int[] expected = {10, 11, 0, 40, 14};
    for (int i = 0; i < expected.length; i++) {
      assertEquals(i + 1, result.getTimeByIndex(i));
      assertEquals(i == 2, result.getColumn(0).isNull(i));
      if (i != 2) assertEquals(expected[i], result.getColumn(0).getInt(i));
      assertEquals(7, result.getColumn(1).getInt(i));
    }
    reader.close();
  }

  @Test
  public void testDifferentOutputTypeUsesScalarWrites() throws IOException {
    PriorityMergeReader reader = new AlignedPriorityMergeReader();
    List<TSDataType> types = Arrays.asList(TSDataType.DATE, TSDataType.INT32);
    reader.addAlignedTsBlock(
        block(new long[] {1}, new Integer[] {20261210}, new Integer[] {null}),
        priority(1),
        1,
        types);
    TsBlockBuilder builder = new TsBlockBuilder(types);
    builder.enableSegmentedColumnBuilder(0);
    builder.enableSegmentedColumnBuilder(1);
    assertFalse(reader.appendNextAlignedRow(builder));
    appendRow(reader.nextTimeValuePair(), builder);
    reader.flushAlignedRows(builder);
    TsBlock result = builder.build();
    assertEquals(1, result.getTimeByIndex(0));
    assertEquals(20261210, result.getColumn(0).getInt(0));
    assertTrue(result.getColumn(1).isNull(0));
    assertEquals(0, reader.getUsedMemorySize());
    reader.close();
  }

  @Test
  public void testUncontestedRangesRetainEncodingInBothOrders() throws IOException {
    for (boolean descending : new boolean[] {false, true}) {
      PriorityMergeReader reader =
          descending ? new AlignedDescPriorityMergeReader() : new AlignedPriorityMergeReader();
      TsBlock a =
          block(
              new long[] {1, 2, 5, 6},
              new Integer[] {10, 10, 10, 10},
              new Integer[] {null, null, 30, 30});
      TsBlock b =
          block(
              new long[] {3, 4, 7, 8},
              new Integer[] {20, 20, 20, 20},
              new Integer[] {40, 40, 40, 40});
      if (descending) {
        a.reverse();
        b.reverse();
      }
      reader.addAlignedTsBlock(a, priority(1), a.getEndTime(), TYPES);
      reader.addAlignedTsBlock(b, priority(2), b.getEndTime(), TYPES);
      TsBlockBuilder builder = encodedBuilder();
      while (reader.hasNextTimeValuePair()) assertTrue(reader.appendNextAlignedRow(builder));
      reader.flushAlignedRows(builder);
      TsBlock result = builder.build();
      TsBlockSerde serde = new TsBlockSerde();
      TsBlock decoded = serde.deserialize(serde.serialize(result));
      assertEquals(8, result.getPositionCount());
      assertTrue(result.getColumn(0) instanceof SegmentedColumn);
      SegmentedColumn column = (SegmentedColumn) result.getColumn(0);
      for (int i = 0; i < column.getSegmentCount(); i++)
        assertTrue(column.getSegment(i) instanceof RunLengthEncodedColumn);
      for (int i = 0; i < 8; i++) {
        int time = descending ? 8 - i : i + 1;
        assertEquals(time, result.getTimeByIndex(i));
        assertEquals(time % 4 == 1 || time % 4 == 2 ? 10 : 20, result.getColumn(0).getInt(i));
        assertEquals(time <= 2, result.getColumn(1).isNull(i));
        assertEquals(time, decoded.getTimeByIndex(i));
        for (int c = 0; c < 2; c++) {
          assertEquals(result.getColumn(c).isNull(i), decoded.getColumn(c).isNull(i));
          if (!result.getColumn(c).isNull(i))
            assertEquals(result.getColumn(c).getInt(i), decoded.getColumn(c).getInt(i));
        }
      }
      assertEquals(0, reader.getUsedMemorySize());
      reader.close();
      assertEquals(descending ? 20 : 10, result.getColumn(0).getInt(0));
    }
  }

  @Test
  public void testConflictsAndStreamingRowsMatchExistingMerge() throws IOException {
    for (boolean descending : new boolean[] {false, true}) {
      for (boolean streaming : new boolean[] {false, true}) {
        PriorityMergeReader expected =
            descending ? new AlignedDescPriorityMergeReader() : new AlignedPriorityMergeReader();
        PriorityMergeReader actual =
            descending ? new AlignedDescPriorityMergeReader() : new AlignedPriorityMergeReader();
        TsBlock[] blocks = {
          block(
              new long[] {1, 2, 3, 4, 6},
              new Integer[] {10, 10, 10, 10, 10},
              new Integer[] {11, 12, 13, null, 16}),
          block(
              new long[] {2, 3, 4, 5},
              new Integer[] {20, null, 20, 20},
              new Integer[] {null, 23, null, 25}),
          block(new long[] {3, 6, 7}, new Integer[] {null, 30, 30}, new Integer[] {33, null, 37})
        };
        for (int i = 0; i < blocks.length; i++) {
          TsBlock b = blocks[i];
          if (descending) b.reverse();
          expected.addReader(b.getTsBlockAlignedRowIterator(), priority(i), b.getEndTime());
          if (streaming && i == 1)
            actual.addReader(b.getTsBlockAlignedRowIterator(), priority(i), b.getEndTime());
          else actual.addAlignedTsBlock(b, priority(i), b.getEndTime(), TYPES);
        }
        TsBlockBuilder builder = encodedBuilder();
        while (actual.hasNextTimeValuePair()) {
          assertEquals(expected.currentTimeValuePair().getTimestamp(), actual.currentTime());
          if (!actual.appendNextAlignedRow(builder)) appendRow(actual.nextTimeValuePair(), builder);
          TimeValuePair row = expected.nextTimeValuePair();
          // Build at each output boundary, as windowed scans may return short blocks.
          actual.flushAlignedRows(builder);
          TsBlock result = builder.build();
          assertEquals(row.getTimestamp(), result.getTimeByIndex(0));
          for (int c = 0; c < 2; c++) {
            TsPrimitiveType value = row.getValue().getVector()[c];
            assertEquals(value == null, result.getColumn(c).isNull(0));
            if (value != null) assertEquals(value.getInt(), result.getColumn(c).getInt(0));
          }
          builder = encodedBuilder();
        }
        assertTrue(!expected.hasNextTimeValuePair());
        assertEquals(0, actual.getUsedMemorySize());
        expected.close();
        actual.close();
      }
    }
  }

  @Test
  public void testNewPageCanCompeteAtTheNextTimestamp() throws IOException {
    PriorityMergeReader reader = new AlignedPriorityMergeReader();
    reader.addAlignedTsBlock(
        block(new long[] {1, 2, 3}, new Integer[] {10, 10, 10}, new Integer[] {11, 11, 11}),
        priority(1),
        3,
        TYPES);
    TsBlockBuilder builder = encodedBuilder();
    assertTrue(reader.appendNextAlignedRow(builder));
    // The scan discovers this later page only after emitting time 1.
    reader.addAlignedTsBlock(
        block(new long[] {2}, new Integer[] {20}, new Integer[] {null}), priority(2), 2, TYPES);
    while (reader.hasNextTimeValuePair()) {
      if (!reader.appendNextAlignedRow(builder)) appendRow(reader.nextTimeValuePair(), builder);
    }
    reader.flushAlignedRows(builder);
    TsBlock result = builder.build();
    assertEquals(3, result.getPositionCount());
    assertEquals(20, result.getColumn(0).getInt(1));
    assertEquals(11, result.getColumn(1).getInt(1));
    assertEquals(10, result.getColumn(0).getInt(2));
    assertEquals(0, reader.getUsedMemorySize());
  }

  private static MergeReaderPriority priority(long version) {
    return new MergeReaderPriority(1, version, 0, false);
  }

  private static TsBlockBuilder encodedBuilder() {
    TsBlockBuilder builder = new TsBlockBuilder(TYPES);
    builder.enableSegmentedColumnBuilder(0);
    builder.enableSegmentedColumnBuilder(1);
    return builder;
  }

  private static void appendRow(TimeValuePair row, TsBlockBuilder builder) {
    builder.getTimeColumnBuilder().writeLong(row.getTimestamp());
    TsPrimitiveType[] values = row.getValue().getVector();
    for (int i = 0; i < values.length; i++) {
      if (values[i] == null) builder.getColumnBuilder(i).appendNull();
      else builder.getColumnBuilder(i).writeTsPrimitiveType(values[i]);
    }
    builder.declarePosition();
  }

  private static TsBlock block(long[] times, Integer[]... values) {
    Column[] columns = new Column[values.length];
    for (int c = 0; c < values.length; c++) {
      SegmentedColumnBuilder builder =
          new SegmentedColumnBuilder(null, times.length, TSDataType.INT32);
      int start = 0;
      while (start < times.length) {
        int end = start + 1;
        while (end < times.length && Objects.equals(values[c][start], values[c][end])) end++;
        if (values[c][start] == null) builder.appendNulls(end - start);
        else
          builder.appendRepeatedValue(
              new IntColumn(1, Optional.empty(), new int[] {values[c][start]}), end - start);
        start = end;
      }
      columns[c] = builder.build();
    }
    return new TsBlock(new TimeColumn(times.length, times), columns);
  }

  /**
   * TimeValuePair with high priority needs to be filled [10, null, null] TimeValuePair with low
   * priority is used to fill the above [null, 2, 3] expected result: [10, 2, 3]
   */
  @Test
  public void test1() {
    TsPrimitiveType[] vector = new TsPrimitiveType[3];
    vector[0] = new TsInt(10);
    TimeValuePair v = new TimeValuePair(1, new TsVector(vector));
    vector = new TsPrimitiveType[3];
    vector[1] = new TsInt(2);
    vector[2] = new TsInt(3);
    TimeValuePair c = new TimeValuePair(1, new TsVector(vector));
    AlignedPriorityMergeReader.fillNullValueInAligned(v, c);
    assertEquals(10, v.getValue().getVector()[0].getInt());
    assertEquals(2, v.getValue().getVector()[1].getInt());
    assertEquals(3, v.getValue().getVector()[2].getInt());
  }

  /**
   * TimeValuePair with high priority needs to be filled [10, 20, null] TimeValuePair with low
   * priority is used to fill the above [null, 2, 3] expected result: [10, 20, 3]
   */
  @Test
  public void test2() {
    TsPrimitiveType[] vector = new TsPrimitiveType[3];
    vector[0] = new TsInt(10);
    vector[1] = new TsInt(20);
    TimeValuePair v = new TimeValuePair(1, new TsVector(vector));
    vector = new TsPrimitiveType[3];
    vector[1] = new TsInt(2);
    vector[2] = new TsInt(3);
    TimeValuePair c = new TimeValuePair(1, new TsVector(vector));
    AlignedPriorityMergeReader.fillNullValueInAligned(v, c);
    assertEquals(10, v.getValue().getVector()[0].getInt());
    assertEquals(20, v.getValue().getVector()[1].getInt());
    assertEquals(3, v.getValue().getVector()[2].getInt());
  }

  /**
   * TimeValuePair with high priority needs to be filled [10, 20, 30] TimeValuePair with low
   * priority is used to fill the above [null, 2, 3] expected result: [10, 20, 30]
   */
  @Test
  public void test3() {
    TsPrimitiveType[] vector = new TsPrimitiveType[3];
    vector[0] = new TsInt(10);
    vector[1] = new TsInt(20);
    vector[2] = new TsInt(30);
    TimeValuePair v = new TimeValuePair(1, new TsVector(vector));
    vector = new TsPrimitiveType[3];
    vector[1] = new TsInt(2);
    vector[2] = new TsInt(3);
    TimeValuePair c = new TimeValuePair(1, new TsVector(vector));
    AlignedPriorityMergeReader.fillNullValueInAligned(v, c);
    assertEquals(10, v.getValue().getVector()[0].getInt());
    assertEquals(20, v.getValue().getVector()[1].getInt());
    assertEquals(30, v.getValue().getVector()[2].getInt());
  }
}
