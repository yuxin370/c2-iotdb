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
import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.read.common.block.TsBlock;
import org.apache.tsfile.read.common.block.column.DictionaryColumn;
import org.apache.tsfile.read.common.block.column.IntColumn;
import org.apache.tsfile.read.common.block.column.NullColumn;
import org.apache.tsfile.read.common.block.column.RunLengthEncodedColumn;
import org.apache.tsfile.read.common.block.column.SegmentedColumn;
import org.apache.tsfile.read.common.block.column.TimeColumn;
import org.apache.tsfile.read.filter.factory.FilterFactory;
import org.apache.tsfile.read.filter.factory.ValueFilterApi;
import org.apache.tsfile.utils.BitMap;

import org.junit.Assert;
import org.junit.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

public class EncodedColumnFilterUtilsTest {

  @Test
  public void testReusableValuesAreEvaluatedOnce() {
    Column encodedColumn = createEncodedColumn();
    boolean[] selection = {true, false, true, true, true, false, true, true, true};
    boolean[] expected = {true, false, true, false, true, false, false, true, false};
    AtomicInteger evaluations = new AtomicInteger();

    boolean[] actual =
        EncodedColumnFilterUtils.satisfy(
            encodedColumn,
            selection,
            (column, position) -> {
              evaluations.incrementAndGet();
              return column.getInt(position) > 5;
            });

    Assert.assertArrayEquals(expected, actual);
    Assert.assertEquals(5, evaluations.get());
  }

  @Test
  public void testGeneratedValueFilterUsesEncodedEvaluation() {
    Column encodedColumn = createEncodedColumn();
    boolean[] selection = {true, false, true, true, true, false, true, true, true};
    boolean[] expected = {true, false, true, false, true, false, false, true, false};
    Filter filter = ValueFilterApi.gt(0, 5, TSDataType.INT32);

    boolean[] actual =
        filter.satisfyTsBlock(
            selection,
            new TsBlock(new TimeColumn(9, new long[] {0, 1, 2, 3, 4, 5, 6, 7, 8}), encodedColumn));

    Assert.assertArrayEquals(expected, actual);
  }

  @Test
  public void testBitmapSelectionAvoidsLogicalRowBooleanResult() {
    Column encodedColumn = createEncodedColumn();
    boolean[] selectedPositions = {true, false, true, true, true, false, true, true, true};
    boolean[] expected = {true, false, true, false, true, false, false, true, false};
    BitMap selection = new BitMap(selectedPositions.length);
    for (int i = 0; i < selectedPositions.length; i++) {
      if (selectedPositions[i]) {
        selection.mark(i);
      }
    }
    AtomicInteger evaluations = new AtomicInteger();

    BitMap actual =
        EncodedColumnFilterUtils.satisfy(
            encodedColumn,
            selection,
            (column, position) -> {
              evaluations.incrementAndGet();
              return column.getInt(position) > 5;
            });

    for (int i = 0; i < expected.length; i++) {
      Assert.assertEquals(expected[i], actual.isMarked(i));
    }
    Assert.assertEquals(5, evaluations.get());
  }

  @Test
  public void testEncodedValueFilterTreeUsesBitmapSelection() {
    Column encodedColumn = createEncodedColumn();
    TsBlock block =
        new TsBlock(new TimeColumn(9, new long[] {0, 1, 2, 3, 4, 5, 6, 7, 8}), encodedColumn);
    Filter filter =
        FilterFactory.and(
            ValueFilterApi.gt(0, 5, TSDataType.INT32), ValueFilterApi.lt(0, 9, TSDataType.INT32));
    BitMap selection = new BitMap(9);
    selection.markAll();

    Assert.assertTrue(EncodedColumnFilterUtils.supportsEncodedValueFilter(filter, block));
    BitMap actual = EncodedColumnFilterUtils.satisfyEncodedValueFilter(filter, block, selection);

    boolean[] expected = {true, true, true, false, false, false, false, true, false};
    for (int position = 0; position < expected.length; position++) {
      Assert.assertEquals(expected[position], actual.isMarked(position));
    }
  }

  @Test
  public void testNullFiltersOnEncodedColumns() {
    Column dictionaryValues =
        new IntColumn(2, Optional.of(new boolean[] {true, false}), new int[] {0, 9});
    Column dictionary = DictionaryColumn.create(4, dictionaryValues, new int[] {0, 1, 0, 1});
    Column encodedColumn =
        new SegmentedColumn(TSDataType.INT32, NullColumn.create(TSDataType.INT32, 2), dictionary);
    boolean[] selection = {true, false, true, true, true, true};
    TsBlock tsBlock = new TsBlock(new TimeColumn(6, new long[] {0, 1, 2, 3, 4, 5}), encodedColumn);

    Assert.assertArrayEquals(
        new boolean[] {true, false, true, false, true, false},
        ValueFilterApi.isNull(0).satisfyTsBlock(selection, tsBlock));
    Assert.assertArrayEquals(
        new boolean[] {false, false, false, true, false, true},
        ValueFilterApi.isNotNull(0).satisfyTsBlock(selection, tsBlock));
  }

  @Test
  public void testSatisfyingRangesUseEncodedValues() {
    Column encodedColumn = createEncodedColumn();
    AtomicInteger evaluations = new AtomicInteger();
    List<String> ranges = new ArrayList<>();

    EncodedColumnFilterUtils.forEachSatisfyingRange(
        encodedColumn,
        (column, position) -> {
          evaluations.incrementAndGet();
          return column.getInt(position) > 5;
        },
        (offset, length) -> ranges.add(offset + ":" + length));

    Assert.assertEquals(java.util.Arrays.asList("0:3", "4:2", "7:1"), ranges);
    Assert.assertEquals(5, evaluations.get());
  }

  private static Column createEncodedColumn() {
    Column run = new RunLengthEncodedColumn(new IntColumn(1, Optional.empty(), new int[] {7}), 3);
    Column dictionary =
        DictionaryColumn.create(
            4, new IntColumn(2, Optional.empty(), new int[] {1, 9}), new int[] {0, 1, 1, 0});
    Column plain = new IntColumn(2, Optional.empty(), new int[] {8, 2});
    return new SegmentedColumn(TSDataType.INT32, run, dictionary, plain);
  }
}
