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

package org.apache.iotdb.calc.execution.operator.source.relational.aggregation;

import org.apache.tsfile.block.column.Column;
import org.apache.tsfile.block.column.ColumnBuilder;
import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.read.common.block.column.DeltaEncodedColumn;
import org.apache.tsfile.read.common.block.column.DoubleColumnBuilder;
import org.apache.tsfile.utils.BytesUtils;
import org.junit.Assert;
import org.junit.Test;

public class SumAndAvgAccumulatorTest {

  @Test
  public void sumAndAvgConsumeDeltaPackSummaryWithMask() {
    byte[] packedResiduals = new byte[1];
    BytesUtils.intToBytes(0, packedResiduals, 0, 2);
    BytesUtils.intToBytes(1, packedResiduals, 2, 2);
    BytesUtils.intToBytes(2, packedResiduals, 4, 2);
    Column encoded = DeltaEncodedColumn.createInt(TSDataType.INT32, 100, 4, 2, 3, packedResiduals);

    AvgAccumulator avg = new AvgAccumulator(TSDataType.INT32);
    avg.addInput(
        new Column[] {encoded}, AggregationMask.createSelectAll(encoded.getPositionCount()));
    ColumnBuilder avgResult = new DoubleColumnBuilder(null, 1);
    avg.evaluateFinal(avgResult);
    Assert.assertEquals(107, avgResult.build().getDouble(0), 0);

    SumAccumulator sum = new SumAccumulator(TSDataType.INT32);
    sum.addInput(
        new Column[] {encoded},
        AggregationMask.createSelectedPositions(encoded.getPositionCount(), new int[] {0, 2}, 2));
    ColumnBuilder sumResult = new DoubleColumnBuilder(null, 1);
    sum.evaluateFinal(sumResult);
    Assert.assertEquals(209, sumResult.build().getDouble(0), 0);
  }
}
