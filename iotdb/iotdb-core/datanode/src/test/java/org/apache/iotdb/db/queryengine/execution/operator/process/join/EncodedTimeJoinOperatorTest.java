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

package org.apache.iotdb.db.queryengine.execution.operator.process.join;

import org.apache.iotdb.calc.execution.operator.Operator;
import org.apache.iotdb.commons.queryengine.plan.planner.plan.parameter.InputLocation;
import org.apache.iotdb.db.queryengine.execution.operator.OperatorContext;
import org.apache.iotdb.db.queryengine.execution.operator.process.join.merge.AscTimeComparator;

import io.airlift.units.Duration;
import org.apache.tsfile.block.column.Column;
import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.read.common.block.TsBlock;
import org.apache.tsfile.read.common.block.column.IntColumn;
import org.apache.tsfile.read.common.block.column.LongColumn;
import org.apache.tsfile.read.common.block.column.RunLengthEncodedColumn;
import org.apache.tsfile.read.common.block.column.SegmentedColumn;
import org.apache.tsfile.read.common.block.column.TimeColumn;
import org.junit.Test;
import org.mockito.Mockito;

import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.TimeUnit;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

public class EncodedTimeJoinOperatorTest {

  @Test
  public void testInnerJoinPreservesRleColumns() throws Exception {
    OperatorContext context = newOperatorContext();
    Operator left = new SingleBlockOperator(context, intRleBlock(new long[] {1, 2, 3, 4}, 7));
    Operator right = new SingleBlockOperator(context, longRleBlock(new long[] {2, 3, 4, 5}, 9));
    Map<InputLocation, Integer> outputColumnMap = new HashMap<>();
    outputColumnMap.put(new InputLocation(0, 0), 0);
    outputColumnMap.put(new InputLocation(1, 0), 1);

    InnerTimeJoinOperator join =
        new InnerTimeJoinOperator(
            context,
            Arrays.asList(left, right),
            Arrays.asList(TSDataType.INT32, TSDataType.INT64),
            new AscTimeComparator(),
            outputColumnMap);

    TsBlock result = nextNonEmpty(join);
    assertEquals(3, result.getPositionCount());
    assertEquals(2, result.getTimeByIndex(0));
    assertEquals(4, result.getTimeByIndex(2));
    assertTrue(containsRleValue(result.getColumn(0), 7));
    assertTrue(containsRleValue(result.getColumn(1), 9));
    for (int i = 0; i < result.getPositionCount(); i++) {
      assertEquals(7, result.getColumn(0).getInt(i));
      assertEquals(9, result.getColumn(1).getLong(i));
    }
  }

  @Test
  public void testLeftOuterJoinPreservesRunsAcrossRowWiseCopy() throws Exception {
    OperatorContext context = newOperatorContext();
    Operator left = new SingleBlockOperator(context, intRleBlock(new long[] {1, 2, 3, 4}, 7));
    Operator right = new SingleBlockOperator(context, longRleBlock(new long[] {2, 4}, 9));

    LeftOuterTimeJoinOperator join =
        new LeftOuterTimeJoinOperator(
            context,
            left,
            1,
            right,
            Arrays.asList(TSDataType.INT32, TSDataType.INT64),
            new AscTimeComparator());

    TsBlock result = nextNonEmpty(join);
    assertEquals(4, result.getPositionCount());
    assertTrue(result.getColumn(0) instanceof RunLengthEncodedColumn);
    assertTrue(containsRleValue(result.getColumn(0), 7));
    assertTrue(result.getColumn(1) instanceof SegmentedColumn);
    assertTrue(containsRleValue(result.getColumn(1), 9));
    for (int i = 0; i < result.getPositionCount(); i++) {
      assertEquals(i + 1, result.getTimeByIndex(i));
      assertEquals(7, result.getColumn(0).getInt(i));
      boolean matched = i == 1 || i == 3;
      assertEquals(!matched, result.getColumn(1).isNull(i));
      if (matched) {
        assertEquals(9, result.getColumn(1).getLong(i));
      }
    }
  }

  private static OperatorContext newOperatorContext() {
    OperatorContext context = Mockito.mock(OperatorContext.class);
    Mockito.when(context.getMaxRunTimeForTest()).thenReturn(new Duration(1, TimeUnit.SECONDS));
    return context;
  }

  private static TsBlock intRleBlock(long[] times, int value) {
    Column valueColumn = new IntColumn(1, Optional.empty(), new int[] {value});
    return new TsBlock(
        new TimeColumn(times.length, times), new RunLengthEncodedColumn(valueColumn, times.length));
  }

  private static TsBlock longRleBlock(long[] times, long value) {
    Column valueColumn = new LongColumn(1, Optional.empty(), new long[] {value});
    return new TsBlock(
        new TimeColumn(times.length, times), new RunLengthEncodedColumn(valueColumn, times.length));
  }

  private static TsBlock nextNonEmpty(Operator operator) throws Exception {
    while (!operator.isFinished()) {
      operator.isBlocked().get();
      if (!operator.hasNext()) {
        continue;
      }
      TsBlock result = operator.next();
      if (result != null && !result.isEmpty()) {
        return result;
      }
    }
    throw new AssertionError("join produced no result");
  }

  private static boolean containsRleValue(Column column, long expected) {
    if (column instanceof RunLengthEncodedColumn) {
      return !column.isNull(0) && column.getLong(0) == expected;
    }
    if (column instanceof SegmentedColumn) {
      SegmentedColumn segmented = (SegmentedColumn) column;
      for (int i = 0; i < segmented.getSegmentCount(); i++) {
        if (containsRleValue(segmented.getSegment(i), expected)) {
          return true;
        }
      }
    }
    return false;
  }

  private static final class SingleBlockOperator implements Operator {

    private final OperatorContext context;
    private final TsBlock block;
    private boolean consumed;

    private SingleBlockOperator(OperatorContext context, TsBlock block) {
      this.context = context;
      this.block = block;
    }

    @Override
    public OperatorContext getOperatorContext() {
      return context;
    }

    @Override
    public TsBlock next() {
      consumed = true;
      return block;
    }

    @Override
    public boolean hasNext() {
      return !consumed;
    }

    @Override
    public void close() {}

    @Override
    public boolean isFinished() {
      return consumed;
    }

    @Override
    public long calculateMaxPeekMemory() {
      return block.getRetainedSizeInBytes();
    }

    @Override
    public long calculateMaxReturnSize() {
      return block.getRetainedSizeInBytes();
    }

    @Override
    public long calculateRetainedSizeAfterCallingNext() {
      return 0;
    }

    @Override
    public long ramBytesUsed() {
      return block.getRetainedSizeInBytes();
    }
  }
}
