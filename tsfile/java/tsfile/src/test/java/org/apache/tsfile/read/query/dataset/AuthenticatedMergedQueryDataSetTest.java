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
import org.apache.tsfile.read.common.Path;
import org.apache.tsfile.read.common.RowRecord;
import org.apache.tsfile.read.common.block.column.IntColumn;
import org.apache.tsfile.read.common.block.column.LongColumn;

import org.junit.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Optional;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

public class AuthenticatedMergedQueryDataSetTest {

  @Test
  public void testTimestampUnionPreservesCompressedColumns() throws Exception {
    AuthenticatedMergedQueryDataSet dataSet = dataSet(true);

    assertRow(dataSet, 1, 10, null);
    assertRow(dataSet, 2, null, 20);
    assertRow(dataSet, 3, 30, 300);
    assertFalse(dataSet.hasNext());
  }

  @Test
  public void testDescendingMerge() throws Exception {
    AuthenticatedMergedQueryDataSet dataSet = dataSet(false);

    assertRow(dataSet, 3, 30, 300);
    assertRow(dataSet, 2, null, 20);
    assertRow(dataSet, 1, 10, null);
    assertFalse(dataSet.hasNext());
  }

  private static AuthenticatedMergedQueryDataSet dataSet(boolean ascending) {
    List<Path> paths =
        Arrays.asList(new Path("root.secure.d1.a", true), new Path("root.secure.d2.b", true));
    List<TSDataType> types = Arrays.asList(TSDataType.INT32, TSDataType.INT32);
    List<List<AuthenticatedQueryDataSet.CommittedBatch>> batches =
        Arrays.asList(
            Collections.singletonList(batch(new long[] {1, 3}, new int[] {10, 30})),
            Collections.singletonList(batch(new long[] {2, 3}, new int[] {20, 300})));
    return new AuthenticatedMergedQueryDataSet(paths, types, batches, false, ascending);
  }

  private static AuthenticatedQueryDataSet.CommittedBatch batch(long[] times, int[] values) {
    return AuthenticatedQueryDataSet.committedBatch(
        new LongColumn(times.length, Optional.empty(), times),
        Collections.singletonList(new IntColumn(values.length, Optional.empty(), values)));
  }

  private static void assertRow(
      AuthenticatedMergedQueryDataSet dataSet, long timestamp, Integer first, Integer second)
      throws Exception {
    assertTrue(dataSet.hasNext());
    RowRecord row = dataSet.next();
    assertEquals(timestamp, row.getTimestamp());
    if (first == null) {
      assertNull(row.getFields().get(0));
    } else {
      assertEquals(first.intValue(), row.getFields().get(0).getIntV());
    }
    if (second == null) {
      assertNull(row.getFields().get(1));
    } else {
      assertEquals(second.intValue(), row.getFields().get(1).getIntV());
    }
  }
}
