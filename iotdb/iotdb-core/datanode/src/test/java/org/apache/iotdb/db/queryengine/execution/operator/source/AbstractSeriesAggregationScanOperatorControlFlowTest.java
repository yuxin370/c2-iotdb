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

package org.apache.iotdb.db.queryengine.execution.operator.source;

import org.apache.iotdb.commons.queryengine.plan.planner.plan.node.PlanNodeId;
import org.apache.iotdb.db.queryengine.execution.operator.OperatorContext;

import org.apache.tsfile.enums.TSDataType;
import org.junit.Test;

import java.util.Collections;
import java.util.List;
import java.util.Optional;

import static org.junit.Assert.assertEquals;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

public class AbstractSeriesAggregationScanOperatorControlFlowTest {

  @Test
  public void testPreparedChunkIsNotUnpackedByPageStateProbe() throws Exception {
    SeriesScanUtil scanUtil = mock(SeriesScanUtil.class);
    when(scanUtil.hasCachedPageData()).thenReturn(false);
    when(scanUtil.hasNextChunk()).thenReturn(Optional.of(true));
    TestAggregationScanOperator operator = new TestAggregationScanOperator(scanUtil);

    Optional<Boolean> result = operator.calculateCurrentTimeRange();

    assertEquals(Optional.of(false), result);
    assertEquals(0, operator.pageCalculations);
    assertEquals(1, operator.chunkCalculations);
    verify(scanUtil, never()).hasNextPage();
  }

  @Test
  public void testCachedPagesAreResumedBeforeChunkScan() throws Exception {
    SeriesScanUtil scanUtil = mock(SeriesScanUtil.class);
    when(scanUtil.hasCachedPageData()).thenReturn(true);
    TestAggregationScanOperator operator = new TestAggregationScanOperator(scanUtil);

    Optional<Boolean> result = operator.calculateCurrentTimeRange();

    assertEquals(Optional.of(false), result);
    assertEquals(1, operator.pageCalculations);
    assertEquals(0, operator.chunkCalculations);
    verify(scanUtil, never()).hasNextPage();
    verify(scanUtil, never()).hasNextChunk();
  }

  private static final class TestAggregationScanOperator
      extends AbstractSeriesAggregationScanOperator {

    private int pageCalculations;
    private int chunkCalculations;

    private TestAggregationScanOperator(SeriesScanUtil scanUtil) {
      super(
          new PlanNodeId("control-flow-test"),
          mock(OperatorContext.class),
          scanUtil,
          0,
          Collections.emptyList(),
          null,
          true,
          false,
          null,
          0,
          0,
          true);
    }

    private Optional<Boolean> calculateCurrentTimeRange() {
      return calculateAggregationResultForCurrentTimeRange();
    }

    @Override
    protected boolean calcFromCachedData() {
      return false;
    }

    @Override
    protected boolean readAndCalcFromPage() {
      pageCalculations++;
      return false;
    }

    @Override
    protected boolean readAndCalcFromChunk() {
      chunkCalculations++;
      return false;
    }

    @Override
    protected boolean readAndCalcFromFile() {
      return false;
    }

    @Override
    protected List<TSDataType> getResultDataTypes() {
      return Collections.emptyList();
    }

    @Override
    public long ramBytesUsed() {
      return 0;
    }
  }
}
