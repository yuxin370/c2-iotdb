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

package org.apache.iotdb.calc.execution.operator.process;

import org.apache.tsfile.block.column.Column;
import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.read.common.block.TsBlockBuilder;
import org.apache.tsfile.read.common.block.column.BooleanColumn;
import org.apache.tsfile.read.common.block.column.DeltaEncodedColumn;
import org.apache.tsfile.read.common.block.column.DictionaryColumn;
import org.apache.tsfile.utils.BytesUtils;
import org.junit.Test;

import java.util.Collections;
import java.util.Optional;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;

public class FilterAndProjectOperatorTest {

  @Test
  public void testFilteringRetainsDeltaDictionaryView() {
    byte[] packedResiduals = new byte[1];
    BytesUtils.intToBytes(0, packedResiduals, 0, 2);
    BytesUtils.intToBytes(1, packedResiduals, 2, 2);
    BytesUtils.intToBytes(2, packedResiduals, 4, 2);
    DeltaEncodedColumn delta =
        DeltaEncodedColumn.createInt(TSDataType.INT32, 100, 4, 2, 3, packedResiduals);
    Column filter =
        new BooleanColumn(4, Optional.empty(), new boolean[] {true, false, true, false});
    TsBlockBuilder builder = new TsBlockBuilder(Collections.singletonList(TSDataType.INT32));
    builder.enableSegmentedColumnBuilder(0);

    int selectedCount =
        FilterAndProjectOperator.constructFilteredTsBlockPreservingEncoding(
            Collections.singletonList(delta),
            filter,
            builder.getValueColumnBuilders(),
            delta.getPositionCount());
    Column result = builder.getValueColumnBuilders()[0].build();

    assertEquals(2, selectedCount);
    assertTrue(result instanceof DictionaryColumn);
    DictionaryColumn dictionary = (DictionaryColumn) result;
    assertSame(delta, dictionary.getDictionary());
    assertEquals(delta.getPositionCount(), dictionary.getRawIds().length);
    assertEquals(0, dictionary.getId(0));
    assertEquals(2, dictionary.getId(1));
    assertEquals(100, result.getInt(0));
    assertEquals(109, result.getInt(1));
  }
}
