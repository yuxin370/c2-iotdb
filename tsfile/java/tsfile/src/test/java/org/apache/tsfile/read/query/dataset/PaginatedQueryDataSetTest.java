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

package org.apache.tsfile.read.query.dataset;

import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.read.TsFileQueryOptions;
import org.apache.tsfile.read.common.Path;
import org.apache.tsfile.read.common.RowRecord;

import org.junit.Test;

import java.util.Collections;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class PaginatedQueryDataSetTest {

  @Test
  public void testAscendingPaginationStopsReadingAtLimit() throws Exception {
    CountingDataSet source = new CountingDataSet(100);
    PaginatedQueryDataSet paginated =
        new PaginatedQueryDataSet(
            source, TsFileQueryOptions.builder().offset(10).limit(5).build(), true);

    for (int timestamp = 10; timestamp < 15; timestamp++) {
      assertTrue(paginated.hasNext());
      assertEquals(timestamp, paginated.next().getTimestamp());
    }
    assertFalse(paginated.hasNext());
    assertEquals(15, source.getConsumed());
  }

  @Test
  public void testDescendingFallbackRetainsOnlyRequestedTailWindow() throws Exception {
    CountingDataSet source = new CountingDataSet(100);
    PaginatedQueryDataSet paginated =
        new PaginatedQueryDataSet(
            source,
            TsFileQueryOptions.builder()
                .scanOrder(TsFileQueryOptions.ScanOrder.DESCENDING)
                .offset(10)
                .limit(5)
                .build(),
            false);

    for (int timestamp = 89; timestamp >= 85; timestamp--) {
      assertTrue(paginated.hasNext());
      assertEquals(timestamp, paginated.next().getTimestamp());
    }
    assertFalse(paginated.hasNext());
    assertEquals(100, source.getConsumed());
  }

  private static final class CountingDataSet extends QueryDataSet {
    private final int rowCount;
    private int consumed;

    private CountingDataSet(int rowCount) {
      super(
          Collections.singletonList(new Path("root.test.value", true)),
          Collections.singletonList(TSDataType.INT32));
      this.rowCount = rowCount;
    }

    @Override
    public boolean hasNextWithoutConstraint() {
      return consumed < rowCount;
    }

    @Override
    public RowRecord nextWithoutConstraint() {
      return new RowRecord(consumed++);
    }

    private int getConsumed() {
      return consumed;
    }
  }
}
