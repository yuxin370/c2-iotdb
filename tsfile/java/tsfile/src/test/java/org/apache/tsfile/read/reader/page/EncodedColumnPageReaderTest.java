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

package org.apache.tsfile.read.reader.page;

import org.apache.tsfile.block.column.Column;
import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.file.metadata.statistics.Statistics;
import org.apache.tsfile.read.common.block.TsBlock;
import org.apache.tsfile.read.common.block.column.DeltaEncodedColumn;
import org.apache.tsfile.read.common.block.column.DictionaryColumn;
import org.apache.tsfile.read.common.block.column.IntColumn;
import org.apache.tsfile.read.common.block.column.RunLengthEncodedColumn;
import org.apache.tsfile.read.common.block.column.SegmentedColumn;
import org.apache.tsfile.read.common.block.column.TimeColumn;
import org.apache.tsfile.read.filter.factory.ValueFilterApi;
import org.apache.tsfile.read.reader.series.PaginationController;
import org.apache.tsfile.read.telemetry.ColumnEncodingClassifier;
import org.apache.tsfile.read.telemetry.QueryExecutionTelemetry;

import org.junit.Assert;
import org.junit.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

public class EncodedColumnPageReaderTest {

  @Test
  public void testEncodingClassificationPreservesMixedOrderAndDeltaDictionary() {
    Column plain = new IntColumn(2, Optional.empty(), new int[] {7, 8});
    Column rle = new RunLengthEncodedColumn(plain.getRegion(0, 1), 4);
    Column delta = DeltaEncodedColumn.createInt(TSDataType.INT32, 10, 1, 0, 1, new byte[0]);
    Column dictionary = DictionaryColumn.create(4, plain, new int[] {0, 1, 0, 1});
    Column selectedDelta = DictionaryColumn.create(4, delta, new int[] {0, 1, 0, 1});
    Assert.assertTrue(ColumnEncodingClassifier.encodedTypes(plain).isEmpty());
    Assert.assertTrue(ColumnEncodingClassifier.encodedTypes(null).isEmpty());
    Assert.assertEquals(Collections.singleton("RLE"), ColumnEncodingClassifier.encodedTypes(rle));
    Assert.assertEquals(
        Collections.singleton("DICTIONARY"), ColumnEncodingClassifier.encodedTypes(dictionary));
    Assert.assertEquals(
        Collections.singleton("TS_2DIFF"), ColumnEncodingClassifier.encodedTypes(delta));
    Assert.assertEquals(
        Collections.singleton("TS_2DIFF"), ColumnEncodingClassifier.encodedTypes(selectedDelta));
    Column mixed = new SegmentedColumn(TSDataType.INT32, selectedDelta, rle, dictionary, rle);
    Assert.assertArrayEquals(
        new String[] {"TS_2DIFF", "RLE", "DICTIONARY"},
        ColumnEncodingClassifier.encodedTypes(mixed).toArray(new String[0]));
  }

  @Test
  public void testDirectRleFilterAndPaginationPreserveEncoding() throws Exception {
    EncodedColumnPageReader reader =
        new EncodedColumnPageReader(
            new TimeColumn(6, new long[] {0, 1, 2, 3, 4, 5}),
            new RunLengthEncodedColumn(new IntColumn(1, Optional.empty(), new int[] {7}), 6),
            TSDataType.INT32);
    AtomicInteger directCount = new AtomicInteger();
    AtomicInteger fallbackCount = new AtomicInteger();
    reader.setQueryExecutionTelemetry(
        new QueryExecutionTelemetry() {
          @Override
          public void recordOperatorMode(
              String operatorInstance,
              String operatorType,
              String encoding,
              String mode,
              String fallbackReason,
              long materializedRows,
              long materializedBytes) {
            if ("DIRECT".equals(mode)) {
              directCount.incrementAndGet();
            } else if ("SCALAR_FALLBACK".equals(mode)) {
              fallbackCount.incrementAndGet();
            }
          }
        });
    reader.addRecordFilter(ValueFilterApi.gt(0, 5, TSDataType.INT32));
    reader.setLimitOffset(new PaginationController(2, 1));

    TsBlock result = reader.getAllSatisfiedData();

    Assert.assertEquals(2, result.getPositionCount());
    Assert.assertEquals(1, result.getTimeByIndex(0));
    Assert.assertEquals(2, result.getTimeByIndex(1));
    Assert.assertEquals(7, result.getColumn(0).getInt(0));
    Assert.assertFalse(ColumnEncodingClassifier.encodedTypes(result.getColumn(0)).isEmpty());
    Assert.assertTrue(directCount.get() > 0);
    Assert.assertEquals(0, fallbackCount.get());
  }

  @Test
  public void testAlignedColumnsUseTheSameDirectBridge() throws Exception {
    EncodedColumnPageReader reader =
        new EncodedColumnPageReader(
            new TimeColumn(4, new long[] {10, 11, 12, 13}),
            Arrays.asList(
                new RunLengthEncodedColumn(new IntColumn(1, Optional.empty(), new int[] {7}), 4),
                new RunLengthEncodedColumn(new IntColumn(1, Optional.empty(), new int[] {20}), 4)),
            Arrays.asList(TSDataType.INT32, TSDataType.INT32));
    AtomicInteger directCount = new AtomicInteger();
    AtomicInteger fallbackCount = new AtomicInteger();
    reader.setQueryExecutionTelemetry(
        new QueryExecutionTelemetry() {
          @Override
          public void recordOperatorMode(
              String operatorInstance,
              String operatorType,
              String encoding,
              String mode,
              String fallbackReason,
              long materializedRows,
              long materializedBytes) {
            if ("DIRECT".equals(mode)) {
              directCount.incrementAndGet();
            } else if ("SCALAR_FALLBACK".equals(mode)) {
              fallbackCount.incrementAndGet();
            }
          }
        });
    reader.addRecordFilter(ValueFilterApi.gt(1, 10, TSDataType.INT32));
    reader.setLimitOffset(new PaginationController(2, 1));

    TsBlock result = reader.getAllSatisfiedData();

    Assert.assertEquals(2, result.getPositionCount());
    Assert.assertEquals(11, result.getTimeByIndex(0));
    Assert.assertEquals(12, result.getTimeByIndex(1));
    Assert.assertEquals(7, result.getColumn(0).getInt(0));
    Assert.assertEquals(20, result.getColumn(1).getInt(0));
    Assert.assertFalse(ColumnEncodingClassifier.encodedTypes(result.getColumn(0)).isEmpty());
    Assert.assertFalse(ColumnEncodingClassifier.encodedTypes(result.getColumn(1)).isEmpty());
    Assert.assertEquals(2, reader.getMeasurementCount());
    Assert.assertTrue(directCount.get() > 0);
    Assert.assertEquals(0, fallbackCount.get());
  }

  @Test
  public void testLazyBridgeDefersLoadingUntilOrderAndPaginationAreKnown() throws Exception {
    Statistics<?> statistics = Statistics.getStatsByType(TSDataType.INT32);
    statistics.setStartTime(10);
    statistics.setEndTime(13);
    statistics.setCount(4);
    AtomicInteger loads = new AtomicInteger();
    PaginationController pagination = new PaginationController(2, 1);
    LazyEncodedColumnPageReader reader =
        new LazyEncodedColumnPageReader(
            Arrays.asList(TSDataType.INT32),
            statistics,
            statistics,
            Arrays.asList(statistics),
            (filter, actualPagination, ascending, recorder, telemetry) -> {
              loads.incrementAndGet();
              Assert.assertNotNull(filter);
              Assert.assertSame(pagination, actualPagination);
              Assert.assertFalse(ascending);
              EncodedColumnPageReader delegate =
                  new EncodedColumnPageReader(
                      new TimeColumn(4, new long[] {10, 11, 12, 13}),
                      new RunLengthEncodedColumn(
                          new IntColumn(1, Optional.empty(), new int[] {7}), 4),
                      TSDataType.INT32);
              delegate.addRecordFilter(filter);
              delegate.setLimitOffset(actualPagination);
              return delegate.getAllSatisfiedData(recorder);
            });

    Assert.assertEquals(0, loads.get());
    reader.addRecordFilter(ValueFilterApi.gt(0, 5, TSDataType.INT32));
    reader.setLimitOffset(pagination);
    reader.setScanOrder(false);
    Assert.assertTrue(reader.supportsScanOrderAwarePagination());

    TsBlock result = reader.getAllSatisfiedData();

    Assert.assertEquals(1, loads.get());
    Assert.assertEquals(2, result.getPositionCount());
    Assert.assertSame(result, reader.getAllSatisfiedData());
    Assert.assertEquals(1, loads.get());
  }
}
