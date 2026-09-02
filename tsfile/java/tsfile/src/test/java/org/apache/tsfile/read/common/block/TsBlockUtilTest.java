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

package org.apache.tsfile.read.common.block;

import org.apache.tsfile.block.column.Column;
import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.read.common.block.column.DictionaryColumn;
import org.apache.tsfile.read.common.block.column.IntColumn;
import org.apache.tsfile.read.common.block.column.RunLengthEncodedColumn;
import org.apache.tsfile.read.common.block.column.SegmentedColumn;
import org.apache.tsfile.read.common.block.column.TimeColumn;
import org.apache.tsfile.read.filter.factory.ValueFilterApi;
import org.apache.tsfile.read.reader.series.PaginationController;

import org.junit.Assert;
import org.junit.Test;

import java.util.Collections;
import java.util.Optional;

public class TsBlockUtilTest {

  @Test
  public void testEncodedBitmapFilterPaginationPreservesSegments() {
    Column runSeven =
        new RunLengthEncodedColumn(new IntColumn(1, Optional.empty(), new int[] {7}), 3);
    Column dictionary =
        DictionaryColumn.create(
            4, new IntColumn(3, Optional.empty(), new int[] {2, 8, 5}), new int[] {0, 1, 2, 1});
    Column runNine =
        new RunLengthEncodedColumn(new IntColumn(1, Optional.empty(), new int[] {9}), 2);
    Column values = new SegmentedColumn(TSDataType.INT32, runSeven, dictionary, runNine);
    TsBlock source = new TsBlock(new TimeColumn(9, new long[] {0, 1, 2, 3, 4, 5, 6, 7, 8}), values);

    TsBlockBuilder builder = new TsBlockBuilder(Collections.singletonList(TSDataType.INT32));
    builder.enableSegmentedColumnBuilder(0);
    TsBlock result =
        TsBlockUtil.applyFilterAndLimitOffsetToTsBlock(
            source,
            builder,
            ValueFilterApi.gt(0, 5, TSDataType.INT32),
            new PaginationController(4, 1));

    Assert.assertEquals(4, result.getPositionCount());
    Assert.assertArrayEquals(
        new long[] {1, 2, 4, 6},
        new long[] {
          result.getTimeByIndex(0),
          result.getTimeByIndex(1),
          result.getTimeByIndex(2),
          result.getTimeByIndex(3)
        });
    Assert.assertTrue(result.getColumn(0) instanceof SegmentedColumn);
    Assert.assertArrayEquals(
        new int[] {7, 7, 8, 8},
        new int[] {
          result.getColumn(0).getInt(0),
          result.getColumn(0).getInt(1),
          result.getColumn(0).getInt(2),
          result.getColumn(0).getInt(3)
        });
  }
}
