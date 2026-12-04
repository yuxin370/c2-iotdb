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

package org.apache.tsfile.encoding.segment;

import org.apache.tsfile.block.column.Column;
import org.apache.tsfile.encrypt.segment.QueryRequirement;
import org.apache.tsfile.read.common.block.column.IntColumn;
import org.apache.tsfile.read.common.block.column.RunLengthEncodedColumn;
import org.apache.tsfile.read.common.block.column.SegmentedColumn;

import org.junit.Test;

import java.util.Arrays;
import java.util.Optional;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

public class LogicalPositionRangesTest {

  @Test
  public void testAscendingAndDescendingRunsMaterializeOnlyOnDemand() {
    LogicalPositionRanges ascending =
        LogicalPositionRanges.builder(QueryIntent.ScanOrder.ASCENDING)
            .addRange(10, 15)
            .addRange(20, 23)
            .build();
    assertEquals(2, ascending.getRunCount());
    assertEquals(8, ascending.getPositionCount());
    assertArrayEquals(new long[] {10, 11, 12, 13, 14, 20, 21, 22}, ascending.toArray());

    LogicalPositionRanges descending =
        LogicalPositionRanges.fromRanges(
            ascending.asAscendingRanges(), QueryIntent.ScanOrder.DESCENDING);
    assertEquals(2, descending.getRunCount());
    assertArrayEquals(new long[] {22, 21, 20, 14, 13, 12, 11, 10}, descending.toArray());
    assertTrue(
        ascending.hasSamePositions(
            LogicalPositionRanges.fromRanges(
                ascending.asAscendingRanges(), QueryIntent.ScanOrder.ASCENDING)));
    assertFalse(ascending.hasSamePositions(descending));

    LogicalPositionRanges millionRows =
        LogicalPositionRanges.builder(QueryIntent.ScanOrder.ASCENDING)
            .addRange(0, 1_000_000)
            .build();
    assertEquals(1_000_000, millionRows.getPositionCount());
    assertEquals(1, millionRows.getRunCount());
  }

  @Test
  public void testMatchesAscendingRangeAgainstCompactRuns() {
    LogicalPositionRanges positions =
        LogicalPositionRanges.builder(QueryIntent.ScanOrder.ASCENDING)
            .addRange(10, 15)
            .addRange(20, 24)
            .build();

    assertTrue(positions.matchesAscendingRange(1, 11, 4));
    assertTrue(positions.matchesAscendingRange(5, 20, 4));
    assertFalse(positions.matchesAscendingRange(3, 13, 4));
    assertFalse(positions.matchesAscendingRange(5, 19, 4));
    assertFalse(positions.matchesAscendingRange(8, 23, 2));

    LogicalPositionRanges descending =
        LogicalPositionRanges.fromRanges(
            positions.asAscendingRanges(), QueryIntent.ScanOrder.DESCENDING);
    assertFalse(descending.matchesAscendingRange(0, 23, 2));
  }

  @Test
  public void testEncodedColumnSubsetPreservesRuns() {
    Column source =
        new RunLengthEncodedColumn(new IntColumn(1, Optional.empty(), new int[] {7}), 12);
    LogicalPositionRanges sourcePositions =
        LogicalPositionRanges.builder(QueryIntent.ScanOrder.ASCENDING).addRange(100, 112).build();
    LogicalPositionRanges selected =
        LogicalPositionRanges.builder(QueryIntent.ScanOrder.ASCENDING)
            .addRange(102, 105)
            .addRange(108, 110)
            .build();

    Column result = sourcePositions.selectFrom(source, selected);

    assertEquals(5, result.getPositionCount());
    assertTrue(
        result instanceof RunLengthEncodedColumn
            || (result instanceof SegmentedColumn
                && ((SegmentedColumn) result).getSegment(0) instanceof RunLengthEncodedColumn));
    for (int index = 0; index < result.getPositionCount(); index++) {
      assertEquals(7, result.getInt(index));
    }
  }

  @Test
  public void testOppositeOrderSelectionUsesIndexedCompatibilityBoundary() {
    Column source = new IntColumn(6, Optional.empty(), new int[] {100, 101, 102, 103, 104, 105});
    LogicalPositionRanges sourcePositions =
        LogicalPositionRanges.builder(QueryIntent.ScanOrder.ASCENDING).addRange(10, 16).build();
    LogicalPositionRanges selected =
        LogicalPositionRanges.fromRanges(
            Arrays.asList(
                new QueryRequirement.LogicalRange(11, 13),
                new QueryRequirement.LogicalRange(14, 16)),
            QueryIntent.ScanOrder.DESCENDING);

    Column result = sourcePositions.selectFrom(source, selected);

    assertEquals(4, result.getPositionCount());
    assertEquals(105, result.getInt(0));
    assertEquals(104, result.getInt(1));
    assertEquals(102, result.getInt(2));
    assertEquals(101, result.getInt(3));
  }

  @Test
  public void testScatteredSelectionFromContiguousColumnChecksBounds() {
    Column column = new IntColumn(5, Optional.empty(), new int[] {0, 1, 2, 3, 4});
    LogicalPositionRanges source =
        LogicalPositionRanges.builder(QueryIntent.ScanOrder.ASCENDING).addRange(12, 17).build();
    LogicalPositionRanges.Builder subset =
        LogicalPositionRanges.builder(QueryIntent.ScanOrder.ASCENDING);
    subset.addPosition(12).addPosition(14).addPosition(16);
    Column gathered = source.selectFrom(column, subset.build());
    assertEquals(3, gathered.getPositionCount());
    assertEquals(0, gathered.getInt(0));
    assertEquals(2, gathered.getInt(1));
    assertEquals(4, gathered.getInt(2));
    subset.addPosition(20);
    assertThrows(
        IllegalArgumentException.class, () -> source.selectFrom(column, subset.build()));
  }

  @Test
  public void testIntentRestrictionClipsRatherThanExpandsRanges() {
    QueryIntent restricted =
        QueryIntent.builder(0)
            .addLogicalRange(10, 20)
            .build()
            .restrictToLogicalRanges(
                LogicalPositionRanges.fromRanges(
                    Arrays.asList(
                        new QueryRequirement.LogicalRange(5, 15),
                        new QueryRequirement.LogicalRange(30, 35)),
                    QueryIntent.ScanOrder.ASCENDING));

    assertEquals(1, restricted.getLogicalRanges().size());
    assertEquals(10, restricted.getLogicalRanges().get(0).getStartInclusive());
    assertEquals(15, restricted.getLogicalRanges().get(0).getEndExclusive());
  }
}
