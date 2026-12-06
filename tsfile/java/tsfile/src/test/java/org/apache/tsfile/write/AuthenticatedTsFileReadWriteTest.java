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

package org.apache.tsfile.write;

import org.apache.tsfile.common.conf.TSFileConfig;
import org.apache.tsfile.common.conf.TSFileDescriptor;
import org.apache.tsfile.encoding.segment.AuthenticatedPageQueryExecutor;
import org.apache.tsfile.encoding.segment.QueryIntent;
import org.apache.tsfile.encrypt.segment.AuthenticatedFileManifest;
import org.apache.tsfile.encrypt.segment.AuthenticatedQueryExecutionMode;
import org.apache.tsfile.encrypt.segment.AuthenticatedTsFileConfig;
import org.apache.tsfile.encrypt.segment.InMemorySecureTelemetry;
import org.apache.tsfile.encrypt.segment.SecureFormatError;
import org.apache.tsfile.encrypt.segment.SecureFormatException;
import org.apache.tsfile.encrypt.segment.SecureTelemetry;
import org.apache.tsfile.encrypt.segment.SegmentLayoutMode;
import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.exception.write.WriteProcessException;
import org.apache.tsfile.file.metadata.AlignedChunkMetadata;
import org.apache.tsfile.file.metadata.ChunkMetadata;
import org.apache.tsfile.file.metadata.IChunkMetadata;
import org.apache.tsfile.file.metadata.IDeviceID;
import org.apache.tsfile.file.metadata.enums.CompressionType;
import org.apache.tsfile.file.metadata.enums.TSEncoding;
import org.apache.tsfile.read.AuthenticatedNonceAudit;
import org.apache.tsfile.read.AuthenticatedQueryExecutionReport;
import org.apache.tsfile.read.AuthenticatedTsFileInspector;
import org.apache.tsfile.read.TsFileQueryOptions;
import org.apache.tsfile.read.TsFileReader;
import org.apache.tsfile.read.TsFileSequenceReader;
import org.apache.tsfile.read.common.Path;
import org.apache.tsfile.read.common.TimeRange;
import org.apache.tsfile.read.common.block.TsBlock;
import org.apache.tsfile.read.expression.QueryExpression;
import org.apache.tsfile.read.expression.impl.BinaryExpression;
import org.apache.tsfile.read.expression.impl.GlobalTimeExpression;
import org.apache.tsfile.read.expression.impl.SingleSeriesExpression;
import org.apache.tsfile.read.filter.factory.TimeFilterApi;
import org.apache.tsfile.read.filter.factory.ValueFilterApi;
import org.apache.tsfile.read.query.dataset.AuthenticatedQueryDataSet;
import org.apache.tsfile.read.query.dataset.QueryDataSet;
import org.apache.tsfile.read.query.executor.TsFileAggregation;
import org.apache.tsfile.read.query.executor.TsFileAggregationResult;
import org.apache.tsfile.read.reader.IChunkReader;
import org.apache.tsfile.read.reader.IPageReader;
import org.apache.tsfile.read.reader.series.PaginationController;
import org.apache.tsfile.read.telemetry.QueryExecutionTelemetry;
import org.apache.tsfile.utils.Binary;
import org.apache.tsfile.write.record.TSRecord;
import org.apache.tsfile.write.record.Tablet;
import org.apache.tsfile.write.record.datapoint.DoubleDataPoint;
import org.apache.tsfile.write.record.datapoint.FloatDataPoint;
import org.apache.tsfile.write.record.datapoint.IntDataPoint;
import org.apache.tsfile.write.record.datapoint.LongDataPoint;
import org.apache.tsfile.write.record.datapoint.StringDataPoint;
import org.apache.tsfile.write.schema.IMeasurementSchema;
import org.apache.tsfile.write.schema.MeasurementSchema;
import org.apache.tsfile.write.schema.Schema;
import org.apache.tsfile.write.writer.AuthenticatedTsFileKeyRewrapper;
import org.apache.tsfile.write.writer.AuthenticatedTsFileRepair;
import org.apache.tsfile.write.writer.AuthenticatedTsFileRewriter;
import org.apache.tsfile.write.writer.ForceAppendTsFileWriter;
import org.apache.tsfile.write.writer.RestorableTsFileIOWriter;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import java.io.File;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardOpenOption;
import java.time.LocalDate;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

public class AuthenticatedTsFileReadWriteTest {

  private static final byte[] MASTER_KEY =
      "authenticated-tsfile-test-master-key".getBytes(StandardCharsets.UTF_8);
  private static final IDeviceID DEVICE =
      IDeviceID.Factory.DEFAULT_FACTORY.create("root.secure.device");
  private File file;

  @Before
  public void setUp() throws IOException {
    file = File.createTempFile("tsfile-authenticated-segments-", ".tsfile");
  }

  @After
  public void tearDown() throws IOException {
    Files.deleteIfExists(file.toPath());
  }

  @Test
  public void testVersion5SegmentLocalCompressionRoundTripAndFormatMarkers() throws Exception {
    AuthenticatedTsFileConfig secureConfig = secureConfig(MASTER_KEY);
    writeNonAlignedFile(secureConfig);

    byte[] bytes = Files.readAllBytes(file.toPath());
    assertEquals(TSFileConfig.VERSION_NUMBER_V5, bytes[TSFileConfig.MAGIC_STRING.length()]);
    assertTrue(contains(bytes, "CSH1"));
    assertTrue(contains(bytes, "CER1"));
    assertTrue(contains(bytes, "ASC1"));
    assertTrue(contains(bytes, "AMF1"));
    assertEquals(300, readAndValidate(secureConfig));
    try (TsFileSequenceReader sequenceReader =
            new TsFileSequenceReader(file.getAbsolutePath(), secureConfig);
        TsFileReader reader = new TsFileReader(sequenceReader)) {
      QueryDataSet dataSet =
          reader.query(
              QueryExpression.create(
                  Collections.singletonList(new Path(DEVICE, "temperature", true)), null));
      assertTrue(dataSet.hasNext());
      AuthenticatedQueryExecutionReport report = reader.getLastQueryExecutionReport();
      assertEquals(
          AuthenticatedQueryExecutionReport.Mode.AUTHENTICATED_SELECTIVE_DIRECT, report.getMode());
      assertEquals(
          AuthenticatedQueryExecutionReport.FallbackReason.NONE, report.getFallbackReason());
      assertTrue(report.getSelectedCiphertextBytes() <= report.getAvailableCiphertextBytes());
    }
  }

  @Test
  public void testPlainCompressedCrossDeviceQueryUsesBoundedSelectiveMerge() throws Exception {
    AuthenticatedTsFileConfig secureConfig = secureConfig(MASTER_KEY);
    TSFileConfig sharedConfig = TSFileDescriptor.getInstance().getConfig();
    int previousPagePoints = sharedConfig.getMaxNumberOfPointsInPage();
    String previousTimeEncoder = sharedConfig.getTimeEncoder();
    CompressionType previousCompressor = sharedConfig.getCompressor();
    IDeviceID firstDevice = IDeviceID.Factory.DEFAULT_FACTORY.create("root.secure.first");
    IDeviceID secondDevice = IDeviceID.Factory.DEFAULT_FACTORY.create("root.secure.second");
    Path firstPath = new Path(firstDevice, "plain", true);
    Path secondPath = new Path(secondDevice, "plain", true);
    sharedConfig.setMaxNumberOfPointsInPage(4);
    sharedConfig.setTimeEncoder(TSEncoding.PLAIN.name());
    sharedConfig.setCompressor(CompressionType.SNAPPY.name());
    try {
      IMeasurementSchema firstSchema =
          new MeasurementSchema(
              "plain", TSDataType.INT32, TSEncoding.PLAIN, CompressionType.SNAPPY);
      IMeasurementSchema secondSchema =
          new MeasurementSchema(
              "plain", TSDataType.INT32, TSEncoding.PLAIN, CompressionType.SNAPPY);
      try (TsFileWriter writer = new TsFileWriter(file, secureConfig)) {
        writer.registerTimeseries(new Path(firstDevice), firstSchema);
        writer.registerTimeseries(new Path(secondDevice), secondSchema);
        for (int index = 0; index < 20; index++) {
          long timestamp = index * 2L;
          TSRecord record = new TSRecord(firstDevice, timestamp);
          record.addTuple(new IntDataPoint("plain", Math.toIntExact(1_000 + timestamp)));
          writer.writeRecord(record);
        }
        TSRecord sharedTimestamp = new TSRecord(secondDevice, 0);
        sharedTimestamp.addTuple(new IntDataPoint("plain", 2_000));
        writer.writeRecord(sharedTimestamp);
        for (int index = 0; index < 19; index++) {
          long timestamp = index * 2L + 1;
          TSRecord record = new TSRecord(secondDevice, timestamp);
          record.addTuple(new IntDataPoint("plain", Math.toIntExact(2_000 + timestamp)));
          writer.writeRecord(record);
        }
      }

      try (TsFileSequenceReader sequenceReader =
              new TsFileSequenceReader(file.getAbsolutePath(), secureConfig);
          TsFileReader reader = new TsFileReader(sequenceReader)) {
        QueryExpression expression =
            QueryExpression.create(Arrays.asList(firstPath, secondPath), null);
        QueryDataSet full = reader.query(expression);
        int rowCount = 0;
        while (full.hasNext()) {
          org.apache.tsfile.read.common.RowRecord row = full.next();
          long timestamp = row.getTimestamp();
          if (timestamp == 0) {
            assertEquals(1_000, row.getFields().get(0).getIntV());
            assertEquals(2_000, row.getFields().get(1).getIntV());
          } else if ((timestamp & 1) == 0) {
            assertEquals(1_000 + timestamp, row.getFields().get(0).getIntV());
            assertNull(row.getFields().get(1));
          } else {
            assertNull(row.getFields().get(0));
            assertEquals(2_000 + timestamp, row.getFields().get(1).getIntV());
          }
          rowCount++;
        }
        assertEquals(39, rowCount);
        assertEquals(
            AuthenticatedQueryExecutionReport.Mode.AUTHENTICATED_SELECTIVE_DIRECT,
            reader.getLastQueryExecutionReport().getMode());
        long fullOpenedSegments = reader.getLastQueryExecutionReport().getOpenedSegmentCount();

        QueryDataSet page =
            reader.query(expression, TsFileQueryOptions.builder().offset(1).limit(3).build());
        for (int timestamp = 1; timestamp <= 3; timestamp++) {
          assertTrue(page.hasNext());
          assertEquals(timestamp, page.next().getTimestamp());
        }
        assertFalse(page.hasNext());
        AuthenticatedQueryExecutionReport report = reader.getLastQueryExecutionReport();
        assertEquals(
            AuthenticatedQueryExecutionReport.Mode.AUTHENTICATED_SELECTIVE_DIRECT,
            report.getMode());
        assertTrue(report.getOpenedSegmentCount() < fullOpenedSegments);
        assertTrue(report.getSelectedCiphertextBytes() <= report.getAvailableCiphertextBytes());
      }
    } finally {
      sharedConfig.setMaxNumberOfPointsInPage(previousPagePoints);
      sharedConfig.setTimeEncoder(previousTimeEncoder);
      sharedConfig.setCompressor(previousCompressor.name());
    }
  }

  @Test
  public void testVersion5RequiresKeyAndRejectsWrongKey() throws Exception {
    AuthenticatedTsFileConfig secureConfig = secureConfig(MASTER_KEY);
    writeNonAlignedFile(secureConfig);

    assertThrows(Exception.class, () -> new TsFileSequenceReader(file.getAbsolutePath()));
    AuthenticatedTsFileConfig wrongKey =
        secureConfig("different-authenticated-master-key".getBytes(StandardCharsets.UTF_8));
    assertThrows(Exception.class, () -> new TsFileSequenceReader(file.getAbsolutePath(), wrongKey));
  }

  @Test
  public void testNonAlignedDirectQueryPrunesPagesAndStopsAtPaginationWindow() throws Exception {
    AuthenticatedTsFileConfig secureConfig =
        AuthenticatedTsFileConfig.builder(MASTER_KEY)
            .externalGeneration(7)
            .fileEpoch(11)
            .segmentLayoutMode(SegmentLayoutMode.FORCE_SEGMENTED)
            .build();
    TSFileConfig sharedConfig = TSFileDescriptor.getInstance().getConfig();
    int previousPagePoints = sharedConfig.getMaxNumberOfPointsInPage();
    String previousTimeEncoder = sharedConfig.getTimeEncoder();
    CompressionType previousCompressor = sharedConfig.getCompressor();
    sharedConfig.setMaxNumberOfPointsInPage(32);
    sharedConfig.setTimeEncoder(TSEncoding.TS_2DIFF.name());
    sharedConfig.setCompressor(CompressionType.UNCOMPRESSED.name());
    try {
      try (TsFileWriter writer = new TsFileWriter(file, secureConfig)) {
        writer.registerTimeseries(
            new Path(DEVICE),
            new MeasurementSchema(
                "temperature",
                TSDataType.INT32,
                TSEncoding.TS_2DIFF,
                CompressionType.UNCOMPRESSED));
        for (int i = 0; i < 256; i++) {
          TSRecord record = new TSRecord(DEVICE, i);
          record.addTuple(new IntDataPoint("temperature", i * 2));
          writer.writeRecord(record);
        }
      }

      try (TsFileSequenceReader sequenceReader =
              new TsFileSequenceReader(file.getAbsolutePath(), secureConfig);
          TsFileReader reader = new TsFileReader(sequenceReader)) {
        QueryExpression all =
            QueryExpression.create(
                Collections.singletonList(new Path(DEVICE, "temperature", true)), null);
        QueryDataSet full = reader.query(all);
        int fullCount = 0;
        while (full.hasNext()) {
          assertEquals(fullCount * 2, full.next().getFields().get(0).getIntV());
          fullCount++;
        }
        assertEquals(256, fullCount);
        assertEquals(
            AuthenticatedQueryExecutionReport.Mode.AUTHENTICATED_SELECTIVE_DIRECT,
            reader.getLastQueryExecutionReport().getMode());
        long fullOpenedSegments = reader.getLastQueryExecutionReport().getOpenedSegmentCount();
        long fullPhysicalBytes = reader.getLastQueryExecutionReport().getPhysicalBytesRead();

        QueryDataSet pageWindow =
            reader.query(
                all,
                TsFileQueryOptions.builder()
                    .scanOrder(TsFileQueryOptions.ScanOrder.DESCENDING)
                    .offset(10)
                    .limit(5)
                    .build());
        for (int i = 0; i < 5; i++) {
          assertTrue(pageWindow.hasNext());
          org.apache.tsfile.read.common.RowRecord row = pageWindow.next();
          assertEquals(245 - i, row.getTimestamp());
          assertEquals(row.getTimestamp() * 2, row.getFields().get(0).getIntV());
        }
        assertFalse(pageWindow.hasNext());
        assertTrue(
            reader.getLastQueryExecutionReport().getOpenedSegmentCount() < fullOpenedSegments);
        assertTrue(
            reader.getLastQueryExecutionReport().getPhysicalBytesRead()
                >= reader.getLastQueryExecutionReport().getSelectedCiphertextBytes());
        assertTrue(reader.getLastQueryExecutionReport().getPhysicalBytesRead() < fullPhysicalBytes);

        QueryExpression narrow =
            QueryExpression.create(
                Collections.singletonList(new Path(DEVICE, "temperature", true)),
                new GlobalTimeExpression(TimeFilterApi.between(100, 104)));
        QueryDataSet range = reader.query(narrow);
        for (int timestamp = 100; timestamp <= 104; timestamp++) {
          assertTrue(range.hasNext());
          org.apache.tsfile.read.common.RowRecord row = range.next();
          assertEquals(timestamp, row.getTimestamp());
          assertEquals(timestamp * 2, row.getFields().get(0).getIntV());
        }
        assertFalse(range.hasNext());
        assertTrue(
            reader.getLastQueryExecutionReport().getOpenedSegmentCount() < fullOpenedSegments);
        assertTrue(reader.getLastQueryExecutionReport().getPhysicalBytesRead() < fullPhysicalBytes);

        QueryExpression valueFilter =
            QueryExpression.create(
                Collections.singletonList(new Path(DEVICE, "temperature", true)),
                new SingleSeriesExpression(
                    new Path(DEVICE, "temperature", true),
                    ValueFilterApi.gt(
                        ValueFilterApi.DEFAULT_MEASUREMENT_INDEX, 400, TSDataType.INT32)));
        QueryDataSet filteredPage =
            reader.query(valueFilter, TsFileQueryOptions.builder().offset(10).limit(5).build());
        for (int timestamp = 211; timestamp <= 215; timestamp++) {
          assertTrue(filteredPage.hasNext());
          org.apache.tsfile.read.common.RowRecord row = filteredPage.next();
          assertEquals(timestamp, row.getTimestamp());
          assertEquals(timestamp * 2, row.getFields().get(0).getIntV());
        }
        assertFalse(filteredPage.hasNext());
        assertEquals(
            AuthenticatedQueryExecutionReport.Mode.AUTHENTICATED_SELECTIVE_DIRECT,
            reader.getLastQueryExecutionReport().getMode());

        TsFileAggregationResult sum = reader.aggregate(all, TsFileAggregation.SUM);
        assertEquals(65280.0, (Double) sum.getValue(), 0.0);
        assertEquals(TsFileAggregationResult.ExecutionLayer.ENGINE, sum.getExecutionLayer());
      }
    } finally {
      sharedConfig.setMaxNumberOfPointsInPage(previousPagePoints);
      sharedConfig.setTimeEncoder(previousTimeEncoder);
      sharedConfig.setCompressor(previousCompressor.name());
    }
  }

  @Test
  public void testAlignedLargeOffsetSkipsPagesWithBitmapOnly() throws Exception {
    AuthenticatedTsFileConfig secureConfig =
        AuthenticatedTsFileConfig.builder(MASTER_KEY)
            .externalGeneration(7)
            .fileEpoch(11)
            .segmentLayoutMode(SegmentLayoutMode.FORCE_SEGMENTED)
            .build();
    TSFileConfig sharedConfig = TSFileDescriptor.getInstance().getConfig();
    int previousPagePoints = sharedConfig.getMaxNumberOfPointsInPage();
    String previousTimeEncoder = sharedConfig.getTimeEncoder();
    CompressionType previousCompressor = sharedConfig.getCompressor();
    sharedConfig.setMaxNumberOfPointsInPage(32);
    sharedConfig.setTimeEncoder(TSEncoding.TS_2DIFF.name());
    sharedConfig.setCompressor(CompressionType.UNCOMPRESSED.name());
    try {
      IMeasurementSchema measurement =
          new MeasurementSchema(
              "sparse", TSDataType.INT32, TSEncoding.TS_2DIFF, CompressionType.UNCOMPRESSED);
      try (TsFileWriter writer = new TsFileWriter(file, secureConfig)) {
        writer.registerAlignedTimeseries(new Path(DEVICE), Collections.singletonList(measurement));
        Tablet tablet = new Tablet(DEVICE.toString(), Collections.singletonList(measurement), 256);
        for (int i = 0; i < 256; i++) {
          tablet.addTimestamp(i, i);
          tablet.addValue("sparse", i, i % 4 == 0 ? null : i * 3);
        }
        writer.writeAligned(tablet);
      }

      try (TsFileSequenceReader sequenceReader =
              new TsFileSequenceReader(file.getAbsolutePath(), secureConfig);
          TsFileReader reader = new TsFileReader(sequenceReader)) {
        QueryExpression all =
            QueryExpression.create(
                Collections.singletonList(new Path(DEVICE, "sparse", true)), null);
        QueryDataSet full = reader.query(all);
        int fullCount = 0;
        while (full.hasNext()) {
          org.apache.tsfile.read.common.RowRecord row = full.next();
          assertTrue(row.getTimestamp() % 4 != 0);
          assertEquals(row.getTimestamp() * 3, row.getFields().get(0).getIntV());
          fullCount++;
        }
        assertEquals(192, fullCount);
        long fullOpenedSegments = reader.getLastQueryExecutionReport().getOpenedSegmentCount();
        long fullPhysicalBytes = reader.getLastQueryExecutionReport().getPhysicalBytesRead();

        QueryDataSet pageWindow =
            reader.query(all, TsFileQueryOptions.builder().offset(130).limit(5).build());
        int[] expectedTimestamps = {174, 175, 177, 178, 179};
        for (int expectedTimestamp : expectedTimestamps) {
          assertTrue(pageWindow.hasNext());
          org.apache.tsfile.read.common.RowRecord row = pageWindow.next();
          assertEquals(expectedTimestamp, row.getTimestamp());
          assertEquals(expectedTimestamp * 3, row.getFields().get(0).getIntV());
        }
        assertFalse(pageWindow.hasNext());
        AuthenticatedQueryExecutionReport report = reader.getLastQueryExecutionReport();
        assertEquals(
            AuthenticatedQueryExecutionReport.Mode.AUTHENTICATED_SELECTIVE_DIRECT,
            report.getMode());
        assertTrue(report.getOpenedSegmentCount() < fullOpenedSegments);
        assertTrue(report.getPhysicalBytesRead() < fullPhysicalBytes);
        assertTrue(report.getSelectedCiphertextBytes() <= report.getAvailableCiphertextBytes());

        assertEquals(192L, reader.aggregate(all, TsFileAggregation.COUNT).getValue());
        long fullCountSegments = reader.getLastQueryExecutionReport().getOpenedSegmentCount();
        TsFileAggregationResult countWindow =
            reader.aggregate(
                all,
                TsFileAggregation.COUNT,
                TsFileQueryOptions.builder().offset(130).limit(5).build());
        assertEquals(5L, countWindow.getValue());
        assertTrue(
            reader.getLastQueryExecutionReport().getOpenedSegmentCount() < fullCountSegments);
      }
    } finally {
      sharedConfig.setMaxNumberOfPointsInPage(previousPagePoints);
      sharedConfig.setTimeEncoder(previousTimeEncoder);
      sharedConfig.setCompressor(previousCompressor.name());
    }
  }

  @Test
  public void testManifestTamperFailsBeforeMetadataUse() throws Exception {
    AuthenticatedTsFileConfig secureConfig = secureConfig(MASTER_KEY);
    writeNonAlignedFile(secureConfig);
    byte[] bytes = Files.readAllBytes(file.toPath());
    int manifest = find(bytes, "AMF1");
    bytes[manifest + 32] ^= 1;
    Files.write(file.toPath(), bytes);

    assertThrows(
        Exception.class, () -> new TsFileSequenceReader(file.getAbsolutePath(), secureConfig));
  }

  @Test
  public void testAlignedTs2DiffRleAndDictionaryRoundTrip() throws Exception {
    InMemorySecureTelemetry telemetry = new InMemorySecureTelemetry();
    AuthenticatedTsFileConfig secureConfig =
        AuthenticatedTsFileConfig.builder(MASTER_KEY)
            .externalGeneration(7)
            .fileEpoch(11)
            .telemetry(telemetry)
            .build();
    TSFileConfig fileConfig = TSFileDescriptor.getInstance().getConfig();
    CompressionType previousTimeCompression = fileConfig.getCompressor();
    fileConfig.setCompressor(CompressionType.UNCOMPRESSED.name());
    try {
      try (TsFileWriter writer = new TsFileWriter(file, secureConfig)) {
        writer.registerAlignedTimeseries(
            new Path(DEVICE),
            Arrays.asList(
                new MeasurementSchema(
                    "delta", TSDataType.INT32, TSEncoding.TS_2DIFF, CompressionType.UNCOMPRESSED),
                new MeasurementSchema(
                    "runs", TSDataType.INT64, TSEncoding.RLE, CompressionType.UNCOMPRESSED),
                new MeasurementSchema(
                    "labels",
                    TSDataType.TEXT,
                    TSEncoding.DICTIONARY,
                    CompressionType.UNCOMPRESSED)));
        for (int i = 0; i < 300; i++) {
          TSRecord record = new TSRecord(DEVICE, i);
          record.addTuple(new IntDataPoint("delta", i * 3));
          record.addTuple(new LongDataPoint("runs", i / 25));
          record.addTuple(
              new StringDataPoint(
                  "labels", new Binary("label-" + (i % 5), StandardCharsets.UTF_8)));
          writer.writeRecord(record);
        }
      }
    } finally {
      fileConfig.setCompressor(previousTimeCompression.name());
    }

    try (TsFileSequenceReader sequenceReader =
            new TsFileSequenceReader(file.getAbsolutePath(), secureConfig);
        TsFileReader reader = new TsFileReader(sequenceReader)) {
      QueryDataSet dataSet =
          reader.query(
              QueryExpression.create(
                  Arrays.asList(
                      new Path(DEVICE, "delta", true),
                      new Path(DEVICE, "runs", true),
                      new Path(DEVICE, "labels", true)),
                  null));
      assertTrue(dataSet instanceof AuthenticatedQueryDataSet);
      assertEquals(
          AuthenticatedQueryExecutionReport.Mode.AUTHENTICATED_SELECTIVE_DIRECT,
          reader.getLastQueryExecutionReport().getMode());
      assertEquals(
          AuthenticatedQueryExecutionReport.FallbackReason.NONE,
          reader.getLastQueryExecutionReport().getFallbackReason());
      int count = 0;
      while (dataSet.hasNext()) {
        org.apache.tsfile.read.common.RowRecord row = dataSet.next();
        assertEquals(count * 3, row.getFields().get(0).getIntV());
        assertEquals(count / 25, row.getFields().get(1).getLongV());
        assertEquals(
            "label-" + (count % 5),
            row.getFields().get(2).getBinaryV().getStringValue(StandardCharsets.UTF_8));
        count++;
      }
      assertEquals(300, count);

      Map<String, List<ChunkMetadata>> chunks = sequenceReader.readChunkMetadataInDevice(DEVICE);
      ChunkMetadata timeChunk = chunks.get("").get(0);
      ChunkMetadata valueChunk = chunks.get("delta").get(0);
      List<AuthenticatedPageQueryExecutor.PairedQueryResult> selective =
          sequenceReader.queryAuthenticatedAlignedPages(
              timeChunk,
              valueChunk,
              QueryIntent.builder(0).timeColumn().addTimeRange(50, 69).build(),
              QueryIntent.builder(1).aligned().build());
      int selectiveCount = 0;
      for (AuthenticatedPageQueryExecutor.PairedQueryResult page : selective) {
        assertTrue(page.isCommitted());
        assertTrue(page.getAuthenticatedCiphertextBytes() <= page.getAvailableCiphertextBytes());
        for (int position = 0; position < page.getCount(); position++) {
          long timestamp = page.getTimeColumn().getLong(position);
          assertEquals(timestamp * 3, page.getValueColumn().getInt(position));
          assertTrue(timestamp >= 50 && timestamp <= 69);
          selectiveCount++;
        }
      }
      assertEquals(20, selectiveCount);

      QueryDataSet authenticatedDataSet =
          reader.query(
              QueryExpression.create(
                  Collections.singletonList(new Path(DEVICE, "delta", true)),
                  BinaryExpression.and(
                      new GlobalTimeExpression(TimeFilterApi.gtEq(50)),
                      new GlobalTimeExpression(TimeFilterApi.ltEq(69)))));
      assertTrue(authenticatedDataSet instanceof AuthenticatedQueryDataSet);
      int authenticatedCount = 0;
      while (authenticatedDataSet.hasNext()) {
        org.apache.tsfile.read.common.RowRecord row = authenticatedDataSet.next();
        assertEquals(50 + authenticatedCount, row.getTimestamp());
        assertEquals(row.getTimestamp() * 3, row.getFields().get(0).getIntV());
        authenticatedCount++;
      }
      assertEquals(20, authenticatedCount);

      QueryDataSet paginatedDataSet =
          reader.query(
              QueryExpression.create(
                  Collections.singletonList(new Path(DEVICE, "delta", true)), null));
      paginatedDataSet.setRowOffset(10);
      paginatedDataSet.setRowLimit(5);
      int paginatedCount = 0;
      while (paginatedDataSet.hasNext()) {
        org.apache.tsfile.read.common.RowRecord row = paginatedDataSet.next();
        assertEquals(10 + paginatedCount, row.getTimestamp());
        assertEquals(row.getTimestamp() * 3, row.getFields().get(0).getIntV());
        paginatedCount++;
      }
      assertEquals(5, paginatedCount);

      QueryDataSet descendingDataSet =
          reader.query(
              QueryExpression.create(
                  Collections.singletonList(new Path(DEVICE, "delta", true)), null),
              TsFileQueryOptions.builder()
                  .scanOrder(TsFileQueryOptions.ScanOrder.DESCENDING)
                  .offset(10)
                  .limit(5)
                  .build());
      int descendingCount = 0;
      while (descendingDataSet.hasNext()) {
        org.apache.tsfile.read.common.RowRecord row = descendingDataSet.next();
        assertEquals(289 - descendingCount, row.getTimestamp());
        assertEquals(row.getTimestamp() * 3, row.getFields().get(0).getIntV());
        descendingCount++;
      }
      assertEquals(5, descendingCount);
      assertEquals(
          AuthenticatedQueryExecutionReport.Mode.AUTHENTICATED_SELECTIVE_DIRECT,
          reader.getLastQueryExecutionReport().getMode());

      QueryDataSet valueFilteredDataSet =
          reader.query(
              QueryExpression.create(
                  Collections.singletonList(new Path(DEVICE, "delta", true)),
                  new SingleSeriesExpression(
                      new Path(DEVICE, "delta", true),
                      ValueFilterApi.gt(
                          ValueFilterApi.DEFAULT_MEASUREMENT_INDEX, 600, TSDataType.INT32))));
      assertTrue(valueFilteredDataSet instanceof AuthenticatedQueryDataSet);
      assertEquals(
          AuthenticatedQueryExecutionReport.Mode.AUTHENTICATED_SELECTIVE_DIRECT,
          reader.getLastQueryExecutionReport().getMode());
      assertEquals(
          AuthenticatedQueryExecutionReport.FallbackReason.NONE,
          reader.getLastQueryExecutionReport().getFallbackReason());
      assertEquals(0, telemetry.snapshot().getObjectCount(SecureTelemetry.Event.QUERY_FALLBACK));
      int valueFilteredCount = 0;
      while (valueFilteredDataSet.hasNext()) {
        org.apache.tsfile.read.common.RowRecord row = valueFilteredDataSet.next();
        assertEquals(201 + valueFilteredCount, row.getTimestamp());
        assertEquals(row.getTimestamp() * 3, row.getFields().get(0).getIntV());
        valueFilteredCount++;
      }
      assertEquals(99, valueFilteredCount);

      QueryDataSet multiColumnFilteredDataSet =
          reader.query(
              QueryExpression.create(
                  Collections.singletonList(new Path(DEVICE, "labels", true)),
                  BinaryExpression.and(
                      new SingleSeriesExpression(
                          new Path(DEVICE, "delta", true),
                          ValueFilterApi.gt(
                              ValueFilterApi.DEFAULT_MEASUREMENT_INDEX, 600, TSDataType.INT32)),
                      new SingleSeriesExpression(
                          new Path(DEVICE, "runs", true),
                          ValueFilterApi.gtEq(
                              ValueFilterApi.DEFAULT_MEASUREMENT_INDEX, 9L, TSDataType.INT64)))));
      int multiColumnFilteredCount = 0;
      while (multiColumnFilteredDataSet.hasNext()) {
        org.apache.tsfile.read.common.RowRecord row = multiColumnFilteredDataSet.next();
        int timestamp = 225 + multiColumnFilteredCount;
        assertEquals(timestamp, row.getTimestamp());
        assertEquals(
            "label-" + (timestamp % 5),
            row.getFields().get(0).getBinaryV().getStringValue(StandardCharsets.UTF_8));
        multiColumnFilteredCount++;
      }
      assertEquals(75, multiColumnFilteredCount);
      assertEquals(
          AuthenticatedQueryExecutionReport.Mode.AUTHENTICATED_SELECTIVE_DIRECT,
          reader.getLastQueryExecutionReport().getMode());

      QueryExpression valueFilterExpression =
          QueryExpression.create(
              Collections.singletonList(new Path(DEVICE, "delta", true)),
              new SingleSeriesExpression(
                  new Path(DEVICE, "delta", true),
                  ValueFilterApi.gt(
                      ValueFilterApi.DEFAULT_MEASUREMENT_INDEX, 600, TSDataType.INT32)));
      QueryDataSet filteredPage =
          reader.query(
              valueFilterExpression, TsFileQueryOptions.builder().offset(10).limit(5).build());
      for (int timestamp = 211; timestamp <= 215; timestamp++) {
        assertTrue(filteredPage.hasNext());
        org.apache.tsfile.read.common.RowRecord row = filteredPage.next();
        assertEquals(timestamp, row.getTimestamp());
        assertEquals(timestamp * 3, row.getFields().get(0).getIntV());
      }
      assertFalse(filteredPage.hasNext());
      assertEquals(
          AuthenticatedQueryExecutionReport.Mode.AUTHENTICATED_SELECTIVE_DIRECT,
          reader.getLastQueryExecutionReport().getMode());

      QueryExpression aggregateExpression =
          QueryExpression.create(
              Collections.singletonList(new Path(DEVICE, "delta", true)),
              new GlobalTimeExpression(TimeFilterApi.between(50, 69)));
      TsFileAggregationResult aggregateCount =
          reader.aggregate(aggregateExpression, TsFileAggregation.COUNT);
      assertEquals(20L, aggregateCount.getValue());
      assertEquals(
          TsFileAggregationResult.ExecutionLayer.ENGINE, aggregateCount.getExecutionLayer());
      TsFileAggregationResult sum =
          reader.aggregate(
              QueryExpression.create(
                  Collections.singletonList(new Path(DEVICE, "delta", true)),
                  new GlobalTimeExpression(TimeFilterApi.between(50, 69))),
              TsFileAggregation.SUM);
      assertEquals(3570.0, (Double) sum.getValue(), 0.0);
      TsFileAggregationResult avg =
          reader.aggregate(
              QueryExpression.create(
                  Collections.singletonList(new Path(DEVICE, "delta", true)),
                  new GlobalTimeExpression(TimeFilterApi.between(50, 69))),
              TsFileAggregation.AVG);
      assertEquals(178.5, (Double) avg.getValue(), 0.0);
      TsFileAggregationResult min =
          reader.aggregate(
              QueryExpression.create(
                  Collections.singletonList(new Path(DEVICE, "delta", true)),
                  new GlobalTimeExpression(TimeFilterApi.between(50, 69))),
              TsFileAggregation.MIN);
      assertEquals(Integer.valueOf(150), min.getValue());
      TsFileAggregationResult max =
          reader.aggregate(
              QueryExpression.create(
                  Collections.singletonList(new Path(DEVICE, "delta", true)),
                  new GlobalTimeExpression(TimeFilterApi.between(50, 69))),
              TsFileAggregation.MAX);
      assertEquals(Integer.valueOf(207), max.getValue());
      assertEquals(
          AuthenticatedQueryExecutionReport.Mode.AUTHENTICATED_SELECTIVE_DIRECT,
          reader.getLastQueryExecutionReport().getMode());

      QueryExpression runsExpression =
          QueryExpression.create(Collections.singletonList(new Path(DEVICE, "runs", true)), null);
      assertEquals(300L, reader.aggregate(runsExpression, TsFileAggregation.COUNT).getValue());
      assertEquals(
          1650.0, (Double) reader.aggregate(runsExpression, TsFileAggregation.SUM).getValue(), 0.0);
      assertEquals(
          5.5, (Double) reader.aggregate(runsExpression, TsFileAggregation.AVG).getValue(), 0.0);
      assertEquals(0L, reader.aggregate(runsExpression, TsFileAggregation.MIN).getValue());
      assertEquals(11L, reader.aggregate(runsExpression, TsFileAggregation.MAX).getValue());

      QueryExpression labelsExpression =
          QueryExpression.create(Collections.singletonList(new Path(DEVICE, "labels", true)), null);
      assertEquals(300L, reader.aggregate(labelsExpression, TsFileAggregation.COUNT).getValue());
      assertEquals(
          new Binary("label-0", StandardCharsets.UTF_8),
          reader.aggregate(labelsExpression, TsFileAggregation.MIN).getValue());
      assertEquals(
          new Binary("label-4", StandardCharsets.UTF_8),
          reader.aggregate(labelsExpression, TsFileAggregation.MAX).getValue());
    }
  }

  @Test
  public void testAuthenticatedFallbackDoesNotPublishDataSetBeforeAllPagesAuthenticate()
      throws Exception {
    AuthenticatedTsFileConfig secureConfig = secureConfig(MASTER_KEY);
    TSFileConfig fileConfig = TSFileDescriptor.getInstance().getConfig();
    CompressionType previousTimeCompression = fileConfig.getCompressor();
    int previousPagePoints = fileConfig.getMaxNumberOfPointsInPage();
    fileConfig.setCompressor(CompressionType.UNCOMPRESSED.name());
    fileConfig.setMaxNumberOfPointsInPage(50);
    try {
      try (TsFileWriter writer = new TsFileWriter(file, secureConfig)) {
        writer.registerAlignedTimeseries(
            new Path(DEVICE),
            Collections.singletonList(
                new MeasurementSchema(
                    "delta", TSDataType.INT32, TSEncoding.TS_2DIFF, CompressionType.UNCOMPRESSED)));
        for (int i = 0; i < 150; i++) {
          TSRecord record = new TSRecord(DEVICE, i);
          record.addTuple(new IntDataPoint("delta", i * 3));
          writer.writeRecord(record);
        }
      }
    } finally {
      fileConfig.setCompressor(previousTimeCompression.name());
      fileConfig.setMaxNumberOfPointsInPage(previousPagePoints);
    }

    byte[] original = Files.readAllBytes(file.toPath());
    byte[] tampered = Arrays.copyOf(original, original.length);
    int firstPage = find(tampered, "ASC1");
    int secondPage = find(tampered, "ASC1", firstPage + 4);
    assertTrue(firstPage >= 0);
    assertTrue(secondPage > firstPage);
    tampered[secondPage + 64] ^= 1;
    Files.write(file.toPath(), tampered);

    try (TsFileSequenceReader sequenceReader =
            new TsFileSequenceReader(file.getAbsolutePath(), secureConfig);
        TsFileReader reader = new TsFileReader(sequenceReader)) {
      assertThrows(
          Exception.class,
          () ->
              reader.query(
                  QueryExpression.create(
                      Collections.singletonList(new Path(DEVICE, "delta", true)),
                      new SingleSeriesExpression(
                          new Path(DEVICE, "delta", true),
                          ValueFilterApi.gt(
                              ValueFilterApi.DEFAULT_MEASUREMENT_INDEX, 10, TSDataType.INT32)))));
    }

    Files.write(file.toPath(), original);
    try (TsFileSequenceReader sequenceReader =
            new TsFileSequenceReader(file.getAbsolutePath(), secureConfig);
        TsFileReader reader = new TsFileReader(sequenceReader)) {
      QueryDataSet recovered =
          reader.query(
              QueryExpression.create(
                  Collections.singletonList(new Path(DEVICE, "delta", true)), null));
      int recoveredRows = 0;
      while (recovered.hasNext()) {
        assertEquals(recoveredRows * 3, recovered.next().getFields().get(0).getIntV());
        recoveredRows++;
      }
      assertEquals(150, recoveredRows);
    }
  }

  @Test
  public void testAuthenticatedAlignedRleFloatDoubleAndNullBitmapRoundTrip() throws Exception {
    AuthenticatedTsFileConfig secureConfig = secureConfig(MASTER_KEY);
    TSFileConfig fileConfig = TSFileDescriptor.getInstance().getConfig();
    CompressionType previousCompression = fileConfig.getCompressor();
    fileConfig.setCompressor(CompressionType.UNCOMPRESSED.name());
    try {
      try (TsFileWriter writer = new TsFileWriter(file, secureConfig)) {
        writer.registerAlignedTimeseries(
            new Path(DEVICE),
            Arrays.asList(
                new MeasurementSchema(
                    "always", TSDataType.INT32, TSEncoding.TS_2DIFF, CompressionType.UNCOMPRESSED),
                new MeasurementSchema(
                    "float_runs", TSDataType.FLOAT, TSEncoding.RLE, CompressionType.UNCOMPRESSED),
                new MeasurementSchema(
                    "double_runs",
                    TSDataType.DOUBLE,
                    TSEncoding.RLE,
                    CompressionType.UNCOMPRESSED)));
        for (int i = 0; i < 300; i++) {
          TSRecord record = new TSRecord(DEVICE, i);
          record.addTuple(new IntDataPoint("always", i));
          if (i % 5 != 0) {
            record.addTuple(new FloatDataPoint("float_runs", (i / 20) * 0.25F));
          }
          if (i % 7 != 1) {
            record.addTuple(new DoubleDataPoint("double_runs", (i / 30) * 0.25));
          }
          writer.writeRecord(record);
        }
      }
    } finally {
      fileConfig.setCompressor(previousCompression.name());
    }

    try (TsFileSequenceReader sequenceReader =
            new TsFileSequenceReader(file.getAbsolutePath(), secureConfig);
        TsFileReader reader = new TsFileReader(sequenceReader)) {
      QueryDataSet dataSet =
          reader.query(
              QueryExpression.create(
                  Arrays.asList(
                      new Path(DEVICE, "float_runs", true), new Path(DEVICE, "double_runs", true)),
                  new GlobalTimeExpression(TimeFilterApi.between(37, 263))));
      assertTrue(dataSet instanceof AuthenticatedQueryDataSet);
      for (int timestamp = 37; timestamp <= 263; timestamp++) {
        if (timestamp % 5 == 0 && timestamp % 7 == 1) {
          continue;
        }
        assertTrue(dataSet.hasNext());
        org.apache.tsfile.read.common.RowRecord row = dataSet.next();
        assertEquals(timestamp, row.getTimestamp());
        if (timestamp % 5 == 0) {
          assertEquals(null, row.getFields().get(0));
        } else {
          assertEquals((timestamp / 20) * 0.25F, row.getFields().get(0).getFloatV(), 0.0F);
        }
        if (timestamp % 7 == 1) {
          assertEquals(null, row.getFields().get(1));
        } else {
          assertEquals((timestamp / 30) * 0.25, row.getFields().get(1).getDoubleV(), 0.0);
        }
      }
      assertFalse(dataSet.hasNext());
    }
  }

  @Test
  public void testStandardAlignedSegmentBridgeAcceptsMissingDeletionLists() throws Exception {
    AuthenticatedTsFileConfig secureConfig =
        AuthenticatedTsFileConfig.builder(MASTER_KEY)
            .externalGeneration(7)
            .fileEpoch(11)
            .segmentLayoutMode(SegmentLayoutMode.FORCE_SEGMENTED)
            .queryExecutionMode(AuthenticatedQueryExecutionMode.SEGMENT_AEAD_ALL)
            .build();
    try {
      try (TsFileWriter writer = new TsFileWriter(file, secureConfig)) {
        writer.registerAlignedTimeseries(
            new Path(DEVICE),
            Collections.singletonList(
                new MeasurementSchema(
                    "runs", TSDataType.INT64, TSEncoding.RLE, CompressionType.UNCOMPRESSED)));
        for (int index = 0; index < 300; index++) {
          TSRecord record = new TSRecord(DEVICE, index);
          record.addTuple(new LongDataPoint("runs", index / 25));
          writer.writeRecord(record);
        }
      }

      try (TsFileSequenceReader reader =
          new TsFileSequenceReader(file.getAbsolutePath(), secureConfig)) {
        Map<String, List<ChunkMetadata>> chunks = reader.readChunkMetadataInDevice(DEVICE);
        ChunkMetadata time = chunks.get("").get(0);
        ChunkMetadata value = chunks.get("runs").get(0);
        assertNull(time.getDeleteIntervalList());
        assertNull(value.getDeleteIntervalList());
        List<IChunkMetadata> values = Collections.singletonList(value);
        IChunkReader chunkReader =
            reader.createAuthenticatedAlignedSegmentChunkReader(
                new AlignedChunkMetadata(time, values), null, QueryExecutionTelemetry.NONE);
        assertTrue(chunkReader != null);
        List<IPageReader> pages = chunkReader.loadPageReaderList();
        assertEquals(1, pages.size());
        IPageReader page = pages.get(0);
        page.setLimitOffset(PaginationController.UNLIMITED_PAGINATION_CONTROLLER);
        TsBlock block = page.getAllSatisfiedData();
        assertEquals(300, block.getPositionCount());
        for (int index = 0; index < block.getPositionCount(); index++) {
          assertEquals(index, block.getTimeByIndex(index));
          assertEquals(index / 25, block.getColumn(0).getLong(index));
        }
      }
    } finally {
      secureConfig.close();
    }
  }

  @Test
  public void testNonAlignedSegmentBridgeAppliesTimeFilterBeforePagination() throws Exception {
    checkNonAlignedSegmentBridgeAppliesTimeFilterBeforePagination(
        SegmentLayoutMode.FORCE_SEGMENTED);
  }

  @Test
  public void testWholePageNonAlignedSegmentBridgeAppliesTimeFilterBeforePagination()
      throws Exception {
    checkNonAlignedSegmentBridgeAppliesTimeFilterBeforePagination(
        SegmentLayoutMode.FORCE_WHOLE_PAGE);
  }

  private void checkNonAlignedSegmentBridgeAppliesTimeFilterBeforePagination(
      SegmentLayoutMode layout) throws Exception {
    AuthenticatedTsFileConfig secureConfig =
        AuthenticatedTsFileConfig.builder(MASTER_KEY)
            .externalGeneration(7)
            .fileEpoch(11)
            .segmentLayoutMode(layout)
            .queryExecutionMode(AuthenticatedQueryExecutionMode.SEGMENT_AEAD_SELECTIVE)
            .build();
    TSFileConfig fileConfig = TSFileDescriptor.getInstance().getConfig();
    int previousPagePoints = fileConfig.getMaxNumberOfPointsInPage();
    fileConfig.setMaxNumberOfPointsInPage(32);
    try {
      try (TsFileWriter writer = new TsFileWriter(file, secureConfig)) {
        writer.registerTimeseries(
            new Path(DEVICE),
            new MeasurementSchema(
                "value", TSDataType.INT32, TSEncoding.RLE, CompressionType.UNCOMPRESSED));
        for (int index = 0; index < 96; index++) {
          TSRecord record = new TSRecord(DEVICE, index);
          record.addTuple(new IntDataPoint("value", index));
          writer.writeRecord(record);
        }
      }
      try (TsFileSequenceReader reader =
          new TsFileSequenceReader(file.getAbsolutePath(), secureConfig)) {
        ChunkMetadata chunk = reader.readChunkMetadataInDevice(DEVICE).get("value").get(0);
        for (boolean withValueFilter : new boolean[] {false, true}) {
          IChunkReader chunkReader =
              reader.createAuthenticatedSegmentChunkReader(
                  chunk, TimeFilterApi.between(10, 90), QueryExecutionTelemetry.NONE);
          PaginationController pagination = new PaginationController(60, 5);
          int count = 0;
          int firstTimestamp = withValueFilter ? 25 : 15;
          for (IPageReader page : chunkReader.loadPageReaderList()) {
            if (withValueFilter) {
              page.addRecordFilter(ValueFilterApi.gtEq(0, 20, TSDataType.INT32));
            }
            page.setLimitOffset(pagination);
            TsBlock block = page.getAllSatisfiedData();
            for (int index = 0; index < block.getPositionCount(); index++) {
              assertEquals(firstTimestamp + count, block.getTimeByIndex(index));
              assertEquals(firstTimestamp + count, block.getColumn(0).getInt(index));
              count++;
            }
          }
          assertEquals(60, count);
          assertEquals(0, pagination.getCurOffset());
          assertEquals(0, pagination.getCurLimit());
        }
      }
    } finally {
      fileConfig.setMaxNumberOfPointsInPage(previousPagePoints);
      secureConfig.close();
    }
  }

  @Test
  public void testAlignedSegmentBridgePreservesSparseColumnsAcrossPagination() throws Exception {
    checkAlignedSegmentBridgePreservesSparseColumnsAcrossPagination(
        SegmentLayoutMode.FORCE_SEGMENTED);
  }

  @Test
  public void testWholePageAlignedSegmentBridgePreservesSparseColumnsAcrossPagination()
      throws Exception {
    checkAlignedSegmentBridgePreservesSparseColumnsAcrossPagination(
        SegmentLayoutMode.FORCE_WHOLE_PAGE);
  }

  private void checkAlignedSegmentBridgePreservesSparseColumnsAcrossPagination(
      SegmentLayoutMode layout) throws Exception {
    AuthenticatedTsFileConfig secureConfig =
        AuthenticatedTsFileConfig.builder(MASTER_KEY)
            .externalGeneration(7)
            .fileEpoch(11)
            .segmentLayoutMode(layout)
            .queryExecutionMode(AuthenticatedQueryExecutionMode.SEGMENT_AEAD_SELECTIVE)
            .build();
    List<IMeasurementSchema> measurements =
        Arrays.asList(
            new MeasurementSchema(
                "dense", TSDataType.INT32, TSEncoding.RLE, CompressionType.UNCOMPRESSED),
            new MeasurementSchema(
                "sparse", TSDataType.INT32, TSEncoding.RLE, CompressionType.UNCOMPRESSED),
            new MeasurementSchema(
                "empty", TSDataType.INT32, TSEncoding.RLE, CompressionType.UNCOMPRESSED));
    TSFileConfig fileConfig = TSFileDescriptor.getInstance().getConfig();
    int previousPagePoints = fileConfig.getMaxNumberOfPointsInPage();
    fileConfig.setMaxNumberOfPointsInPage(32);
    try {
      try (TsFileWriter writer = new TsFileWriter(file, secureConfig)) {
        writer.registerAlignedTimeseries(new Path(DEVICE), measurements);
        Tablet tablet = new Tablet(DEVICE.toString(), measurements, 96);
        for (int index = 0; index < 96; index++) {
          tablet.addTimestamp(index, index);
          tablet.addValue("dense", index, index / 8);
          tablet.addValue("sparse", index, index % 3 == 0 ? null : index);
          tablet.addValue("empty", index, null);
        }
        writer.writeAligned(tablet);
      }
    } finally {
      fileConfig.setMaxNumberOfPointsInPage(previousPagePoints);
    }

    try (TsFileSequenceReader reader =
        new TsFileSequenceReader(file.getAbsolutePath(), secureConfig)) {
      Map<String, List<ChunkMetadata>> chunks = reader.readChunkMetadataInDevice(DEVICE);
      for (boolean withDeletion : new boolean[] {false, true}) {
        if (!withDeletion && layout == SegmentLayoutMode.FORCE_SEGMENTED) {
          AlignedChunkMetadata metadata =
              new AlignedChunkMetadata(
                  chunks.get("").get(0),
                  Arrays.asList(chunks.get("dense").get(0), chunks.get("sparse").get(0)));
          long emptyRead = filteredPayloadBytes(reader, metadata, -1, 0);
          long fullRead = filteredPayloadBytes(reader, metadata, 96, 64);
          assertTrue(emptyRead > 0 && emptyRead < fullRead);
        }
        if (withDeletion) {
          chunks.get("").get(0).insertIntoSortedDeletions(new TimeRange(30, 40));
        }
        IChunkReader chunkReader =
            reader.createAuthenticatedAlignedSegmentChunkReader(
                new AlignedChunkMetadata(
                    chunks.get("").get(0),
                    Arrays.asList(
                        chunks.get("dense").get(0),
                        chunks.get("sparse").get(0),
                        chunks.get("empty").get(0))),
                null,
                QueryExecutionTelemetry.NONE);
        PaginationController pagination = new PaginationController(70, 5);
        int count = 0;
        int timestamp = 5;
        for (IPageReader page : chunkReader.loadPageReaderList()) {
          page.setLimitOffset(pagination);
          TsBlock block = page.getAllSatisfiedData();
          for (int index = 0; index < block.getPositionCount(); index++) {
            if (withDeletion && timestamp == 30) {
              timestamp = 41;
            }
            assertEquals(timestamp, block.getTimeByIndex(index));
            assertEquals(timestamp / 8, block.getColumn(0).getInt(index));
            assertEquals(timestamp % 3 == 0, block.getColumn(1).isNull(index));
            if (timestamp % 3 != 0) {
              assertEquals(timestamp, block.getColumn(1).getInt(index));
            }
            assertTrue(block.getColumn(2).isNull(index));
            timestamp++;
            count++;
          }
        }
        assertEquals(70, count);
        assertEquals(0, pagination.getCurOffset());
        assertEquals(0, pagination.getCurLimit());

        // A non-leading predicate column determines the surviving positions before pagination.
        // Its nulls, value tombstones and time tombstones must also remove the projected row.
        ChunkMetadata sparse = chunks.get("sparse").get(0);
        if (withDeletion) {
          sparse.insertIntoSortedDeletions(new TimeRange(41, 46));
        }
        chunkReader =
            reader.createAuthenticatedAlignedSegmentChunkReader(
                new AlignedChunkMetadata(
                    chunks.get("").get(0), Arrays.asList(chunks.get("dense").get(0), sparse)),
                null,
                QueryExecutionTelemetry.NONE);
        IPageReader filteredPage = chunkReader.loadPageReaderList().get(0);
        filteredPage.addRecordFilter(ValueFilterApi.gtEq(1, 25, TSDataType.INT32));
        filteredPage.setLimitOffset(new PaginationController(7, 3));
        TsBlock filtered = filteredPage.getAllSatisfiedData();
        int[] expected =
            withDeletion
                ? new int[] {29, 47, 49, 50, 52, 53, 55}
                : new int[] {29, 31, 32, 34, 35, 37, 38};
        assertEquals(expected.length, filtered.getPositionCount());
        for (int i = 0; i < expected.length; i++) {
          assertEquals(expected[i], filtered.getTimeByIndex(i));
          assertEquals(expected[i] / 8, filtered.getColumn(0).getInt(i));
          assertEquals(expected[i], filtered.getColumn(1).getInt(i));
        }
      }
    } finally {
      secureConfig.close();
    }
  }

  private static long filteredPayloadBytes(
      TsFileSequenceReader reader, AlignedChunkMetadata metadata, int upperBound, int expectedRows)
      throws IOException {
    class PayloadCounter implements QueryExecutionTelemetry {
      long bytes;

      @Override
      public void recordCiphertextPayloadRead(long length) {
        bytes += length;
      }
    }
    PayloadCounter counter = new PayloadCounter();
    IChunkReader chunk =
        reader.createAuthenticatedAlignedSegmentChunkReader(metadata, null, counter);
    int rows = 0;
    for (IPageReader page : chunk.loadPageReaderList()) {
      page.addRecordFilter(ValueFilterApi.lt(1, upperBound, TSDataType.INT32));
      rows += page.getAllSatisfiedData().getPositionCount();
    }
    assertEquals(expectedRows, rows);
    return counter.bytes;
  }

  @Test
  public void testAuthenticatedAlignedSparseAndFullyNullColumnsUseLegacyVisibility()
      throws Exception {
    AuthenticatedTsFileConfig secureConfig = secureConfig(MASTER_KEY);
    TSFileConfig fileConfig = TSFileDescriptor.getInstance().getConfig();
    CompressionType previousCompression = fileConfig.getCompressor();
    int previousPagePoints = fileConfig.getMaxNumberOfPointsInPage();
    fileConfig.setCompressor(CompressionType.UNCOMPRESSED.name());
    fileConfig.setMaxNumberOfPointsInPage(32);
    List<IMeasurementSchema> measurements =
        Arrays.asList(
            new MeasurementSchema(
                "sparse", TSDataType.INT32, TSEncoding.TS_2DIFF, CompressionType.UNCOMPRESSED),
            new MeasurementSchema(
                "empty", TSDataType.INT32, TSEncoding.TS_2DIFF, CompressionType.UNCOMPRESSED));
    try {
      try (TsFileWriter writer = new TsFileWriter(file, secureConfig)) {
        writer.registerAlignedTimeseries(new Path(DEVICE), measurements);
        Tablet tablet = new Tablet(DEVICE.toString(), measurements, 96);
        for (int i = 0; i < 96; i++) {
          tablet.addTimestamp(i, i);
          tablet.addValue("sparse", i, i == 0 || i == 64 ? i : null);
          tablet.addValue("empty", i, null);
        }
        writer.writeAligned(tablet);
      }
    } finally {
      fileConfig.setCompressor(previousCompression.name());
      fileConfig.setMaxNumberOfPointsInPage(previousPagePoints);
    }

    try (TsFileSequenceReader sequenceReader =
            new TsFileSequenceReader(file.getAbsolutePath(), secureConfig);
        TsFileReader reader = new TsFileReader(sequenceReader)) {
      QueryDataSet sparse =
          reader.query(
              QueryExpression.create(
                  Collections.singletonList(new Path(DEVICE, "sparse", true)), null));
      assertTrue(sparse instanceof AuthenticatedQueryDataSet);
      assertEquals(0, sparse.next().getTimestamp());
      assertEquals(64, sparse.next().getTimestamp());
      assertFalse(sparse.hasNext());

      QueryDataSet empty =
          reader.query(
              QueryExpression.create(
                  Collections.singletonList(new Path(DEVICE, "empty", true)), null));
      assertTrue(empty instanceof AuthenticatedQueryDataSet);
      assertFalse(empty.hasNext());

      QueryDataSet filteredEmpty =
          reader.query(
              QueryExpression.create(
                  Collections.singletonList(new Path(DEVICE, "empty", true)),
                  new SingleSeriesExpression(
                      new Path(DEVICE, "empty", true),
                      ValueFilterApi.gt(
                          ValueFilterApi.DEFAULT_MEASUREMENT_INDEX, 0, TSDataType.INT32))));
      assertTrue(filteredEmpty instanceof AuthenticatedQueryDataSet);
      assertFalse(filteredEmpty.hasNext());

      QueryDataSet projected =
          reader.query(
              QueryExpression.create(
                  Arrays.asList(new Path(DEVICE, "sparse", true), new Path(DEVICE, "empty", true)),
                  null));
      assertTrue(projected instanceof AuthenticatedQueryDataSet);
      assertEquals(0, projected.next().getTimestamp());
      org.apache.tsfile.read.common.RowRecord second = projected.next();
      assertEquals(64, second.getTimestamp());
      assertEquals(64, second.getFields().get(0).getIntV());
      assertEquals(null, second.getFields().get(1));
      assertFalse(projected.hasNext());
    }
  }

  private static boolean isM6Null(int index, long seed) {
    if (index == 0) {
      return false;
    }
    if (index == 1) {
      return true;
    }
    long mixed = seed ^ (index * 0x9e3779b97f4a7c15L);
    mixed ^= mixed >>> 33;
    mixed *= 0xff51afd7ed558ccdL;
    mixed ^= mixed >>> 33;
    return Math.floorMod(mixed, 10_000) < 9_000;
  }

  @Test
  public void testLegacyAlignedM6SingleSparseDateAtPageBoundaryIsVisible() throws Exception {
    TSFileConfig fileConfig = new TSFileConfig();
    fileConfig.setMaxNumberOfPointsInPage(32);
    fileConfig.setGroupSizeInByte(128 * 1024 * 1024);
    fileConfig.setTimeEncoder(TSEncoding.TS_2DIFF.name());
    fileConfig.setCompressor(CompressionType.UNCOMPRESSED.name());
    TSFileConfig sharedConfig = TSFileDescriptor.getInstance().getConfig();
    int previousPagePoints = sharedConfig.getMaxNumberOfPointsInPage();
    String previousTimeEncoder = sharedConfig.getTimeEncoder();
    CompressionType previousCompressor = sharedConfig.getCompressor();
    sharedConfig.setMaxNumberOfPointsInPage(32);
    sharedConfig.setTimeEncoder(TSEncoding.TS_2DIFF.name());
    sharedConfig.setCompressor(CompressionType.UNCOMPRESSED.name());
    IMeasurementSchema measurement =
        new MeasurementSchema(
            "date", TSDataType.DATE, TSEncoding.TS_2DIFF, CompressionType.UNCOMPRESSED);
    try {
      try (TsFileWriter writer = new TsFileWriter(file, new Schema(), fileConfig)) {
        writer.registerAlignedTimeseries(new Path(DEVICE), Collections.singletonList(measurement));
        Tablet tablet = new Tablet(DEVICE.toString(), Collections.singletonList(measurement), 128);
        for (int i = 0; i < 128; i++) {
          tablet.addTimestamp(i, i);
          tablet.addValue(
              "date",
              i,
              isM6Null(i, 4713450529020682895L)
                  ? null
                  : LocalDate.ofEpochDay(-10_000L + Math.floorMod(i * 97L, 20_000L)));
        }
        writer.writeAligned(tablet);
      }
    } finally {
      sharedConfig.setMaxNumberOfPointsInPage(previousPagePoints);
      sharedConfig.setTimeEncoder(previousTimeEncoder);
      sharedConfig.setCompressor(previousCompressor.name());
    }

    try (TsFileSequenceReader sequenceReader = new TsFileSequenceReader(file.getAbsolutePath());
        TsFileReader reader = new TsFileReader(sequenceReader)) {
      QueryDataSet raw =
          reader.query(
              QueryExpression.create(
                  Collections.singletonList(new Path(DEVICE, "date", true)), null));
      boolean rawContainsBoundary = false;
      while (raw.hasNext()) {
        rawContainsBoundary |= raw.next().getTimestamp() == 64;
      }
      assertTrue("unfiltered scan must contain the sparse boundary row", rawContainsBoundary);

      QueryDataSet filtered =
          reader.query(
              QueryExpression.create(
                  Collections.singletonList(new Path(DEVICE, "date", true)),
                  new GlobalTimeExpression(TimeFilterApi.between(63, 64))));
      assertTrue("time filter must retain the sparse boundary row", filtered.hasNext());
      assertEquals(64, filtered.next().getTimestamp());
      assertFalse(filtered.hasNext());

      QueryDataSet date =
          reader.query(
              QueryExpression.create(
                  Collections.singletonList(new Path(DEVICE, "date", true)),
                  new GlobalTimeExpression(TimeFilterApi.between(63, 64))),
              TsFileQueryOptions.builder()
                  .scanOrder(TsFileQueryOptions.ScanOrder.DESCENDING)
                  .deletionIntervals(Collections.singletonList(new TimeRange(42, 47)))
                  .build());
      assertTrue(date.hasNext());
      assertEquals(64, date.next().getTimestamp());
      assertFalse(date.hasNext());
    }
  }

  @Test
  public void testAuthenticatedAlignedQueryDoesNotPublishRowsBeforeAllChunksCommit()
      throws Exception {
    AuthenticatedTsFileConfig secureConfig = secureConfig(MASTER_KEY);
    TSFileConfig fileConfig = TSFileDescriptor.getInstance().getConfig();
    CompressionType previousCompression = fileConfig.getCompressor();
    fileConfig.setCompressor(CompressionType.UNCOMPRESSED.name());
    try {
      try (TsFileWriter writer = new TsFileWriter(file, secureConfig)) {
        writer.registerAlignedTimeseries(
            new Path(DEVICE),
            Collections.singletonList(
                new MeasurementSchema(
                    "delta", TSDataType.INT32, TSEncoding.TS_2DIFF, CompressionType.UNCOMPRESSED)));
        for (int i = 0; i < 100; i++) {
          TSRecord record = new TSRecord(DEVICE, i);
          record.addTuple(new IntDataPoint("delta", i * 3));
          writer.writeRecord(record);
        }
        writer.flush();
        for (int i = 100; i < 200; i++) {
          TSRecord record = new TSRecord(DEVICE, i);
          record.addTuple(new IntDataPoint("delta", i * 3));
          writer.writeRecord(record);
        }
      }
    } finally {
      fileConfig.setCompressor(previousCompression.name());
    }

    byte[] tampered = Files.readAllBytes(file.toPath());
    int lastPage = -1;
    int next = find(tampered, "ASC1");
    while (next >= 0) {
      lastPage = next;
      next = find(tampered, "ASC1", next + 4);
    }
    assertTrue(lastPage >= 0);
    tampered[lastPage + 64] ^= 1;
    Files.write(file.toPath(), tampered);

    try (TsFileSequenceReader sequenceReader =
            new TsFileSequenceReader(file.getAbsolutePath(), secureConfig);
        TsFileReader reader = new TsFileReader(sequenceReader)) {
      assertThrows(
          Exception.class,
          () ->
              reader.query(
                  QueryExpression.create(
                      Collections.singletonList(new Path(DEVICE, "delta", true)), null)));
    }
  }

  @Test
  public void testFeatureOffKeepsVersion4AndOldReaderPath() throws Exception {
    try (TsFileWriter writer = new TsFileWriter(file)) {
      writer.registerTimeseries(
          new Path(DEVICE),
          new MeasurementSchema(
              "temperature", TSDataType.INT32, TSEncoding.TS_2DIFF, CompressionType.SNAPPY));
      TSRecord record = new TSRecord(DEVICE, 0);
      record.addTuple(new IntDataPoint("temperature", 0));
      writer.writeRecord(record);
    }
    byte[] bytes = Files.readAllBytes(file.toPath());
    assertEquals(TSFileConfig.VERSION_NUMBER, bytes[TSFileConfig.MAGIC_STRING.length()]);
    try (TsFileSequenceReader sequenceReader = new TsFileSequenceReader(file.getAbsolutePath());
        TsFileReader reader = new TsFileReader(sequenceReader)) {
      assertEquals(TSFileConfig.VERSION_NUMBER, sequenceReader.readVersionNumber());
      QueryDataSet dataSet =
          reader.query(
              QueryExpression.create(
                  Collections.singletonList(new Path(DEVICE, "temperature", true)), null));
      assertTrue(dataSet.hasNext());
      assertEquals(
          AuthenticatedQueryExecutionReport.Mode.FEATURE_OFF_V4,
          reader.getLastQueryExecutionReport().getMode());
      assertEquals(
          AuthenticatedQueryExecutionReport.FallbackReason.NONE,
          reader.getLastQueryExecutionReport().getFallbackReason());
    }
  }

  @Test
  public void testProductionReaderRejectsPrototypeHeaders() throws Exception {
    AuthenticatedTsFileConfig secureConfig = secureConfig(MASTER_KEY);
    writeNonAlignedFile(secureConfig);
    byte[] original = Files.readAllBytes(file.toPath());
    int cryptoHeader = find(original, "CSH1");
    assertTrue(cryptoHeader >= 0);

    for (String prototypeMagic : Arrays.asList("AGCM", "PGCM")) {
      byte[] prototype = Arrays.copyOf(original, original.length);
      byte[] magic = prototypeMagic.getBytes(StandardCharsets.US_ASCII);
      System.arraycopy(magic, 0, prototype, cryptoHeader, magic.length);
      Files.write(file.toPath(), prototype);

      Exception rejected =
          assertThrows(
              Exception.class,
              () -> new TsFileSequenceReader(file.getAbsolutePath(), secureConfig));
      assertEquals(
          SecureFormatError.PROTOTYPE_FORMAT_UNSUPPORTED, secureFormatFailure(rejected).getError());
    }
  }

  @Test
  public void testOpenedReaderUsesVerifiedMetadataAfterStorageChanges() throws Exception {
    AuthenticatedTsFileConfig secureConfig = secureConfig(MASTER_KEY);
    writeNonAlignedFile(secureConfig);
    try (TsFileSequenceReader sequenceReader =
            new TsFileSequenceReader(file.getAbsolutePath(), secureConfig);
        TsFileReader reader = new TsFileReader(sequenceReader)) {
      org.apache.tsfile.encrypt.segment.FileManifestV1 manifest =
          sequenceReader.getAuthenticatedFileManifest().getManifest();
      byte[] corruptedMetadata = new byte[(int) manifest.getStandardMetadataLength()];
      Arrays.fill(corruptedMetadata, (byte) 0xFF);
      try (RandomAccessFile storage = new RandomAccessFile(file, "rw")) {
        storage.seek(manifest.getStandardMetadataOffset());
        storage.write(corruptedMetadata);
      }
      QueryDataSet dataSet =
          reader.query(
              QueryExpression.create(
                  Collections.singletonList(new Path(DEVICE, "temperature", true)), null));
      int count = 0;
      while (dataSet.hasNext()) {
        assertEquals(count * 3, dataSet.next().getFields().get(0).getIntV());
        count++;
      }
      assertEquals(300, count);
    }
    assertThrows(
        SecureFormatException.class,
        () -> new TsFileSequenceReader(file.getAbsolutePath(), secureConfig));
  }

  @Test
  public void testSegmentedPageStreamReturnsVerifiedPrefixAndRejectsLaterCorruption()
      throws Exception {
    AuthenticatedTsFileConfig secureConfig =
        AuthenticatedTsFileConfig.builder(MASTER_KEY)
            .externalGeneration(7)
            .fileEpoch(11)
            .segmentLayoutMode(SegmentLayoutMode.FORCE_SEGMENTED)
            .queryExecutionMode(AuthenticatedQueryExecutionMode.SEGMENT_AEAD_SELECTIVE)
            .build();
    TSFileConfig fileConfig = TSFileDescriptor.getInstance().getConfig();
    int previousPagePoints = fileConfig.getMaxNumberOfPointsInPage();
    fileConfig.setMaxNumberOfPointsInPage(50);
    try {
      writeNonAlignedFile(secureConfig);
    } finally {
      fileConfig.setMaxNumberOfPointsInPage(previousPagePoints);
    }
    byte[] tampered = Files.readAllBytes(file.toPath());
    int firstPage = find(tampered, "ASC1");
    int secondPage = find(tampered, "ASC1", firstPage + 4);
    assertTrue(secondPage > firstPage);
    tampered[secondPage + 64] ^= 1;
    Files.write(file.toPath(), tampered);
    try (TsFileSequenceReader reader =
        new TsFileSequenceReader(file.getAbsolutePath(), secureConfig)) {
      ChunkMetadata chunk = reader.readChunkMetadataInDevice(DEVICE).get("temperature").get(0);
      IChunkReader chunkReader =
          reader.createAuthenticatedSegmentChunkReader(chunk, null, QueryExecutionTelemetry.NONE);
      List<IPageReader> pages = chunkReader.loadPageReaderList();
      assertTrue(pages.size() > 1);
      TsBlock first = pages.get(0).getAllSatisfiedData();
      assertEquals(50, first.getPositionCount());
      for (int i = 0; i < first.getPositionCount(); i++) {
        assertEquals(i, first.getTimeByIndex(i));
        assertEquals(i * 3, first.getColumn(0).getInt(i));
      }
      assertThrows(SecureFormatException.class, () -> pages.get(1).getAllSatisfiedData());
    }
  }

  @Test
  public void testPageTamperAndTrailingGarbageFailClosed() throws Exception {
    AuthenticatedTsFileConfig secureConfig = secureConfig(MASTER_KEY);
    writeNonAlignedFile(secureConfig);
    byte[] original = Files.readAllBytes(file.toPath());
    int container = find(original, "ASC1");
    assertTrue(container >= 0);
    byte[] tampered = Arrays.copyOf(original, original.length);
    tampered[container + 64] ^= 1;
    Files.write(file.toPath(), tampered);
    assertThrows(Exception.class, () -> readAndValidate(secureConfig));

    byte[] withGarbage = Arrays.copyOf(original, original.length + 1);
    withGarbage[withGarbage.length - 1] = 1;
    Files.write(file.toPath(), withGarbage);
    assertThrows(
        Exception.class, () -> new TsFileSequenceReader(file.getAbsolutePath(), secureConfig));
  }

  @Test
  public void testPartialAuthenticatedStructuresFailClosed() throws Exception {
    AuthenticatedTsFileConfig secureConfig = secureConfig(MASTER_KEY);
    writeNonAlignedFile(secureConfig);
    byte[] complete = Files.readAllBytes(file.toPath());
    int cryptoHeader = find(complete, "CSH1");
    int reservation = find(complete, "CER1");
    int page = find(complete, "ASC1");
    int manifest = find(complete, "AMF1");
    assertTrue(cryptoHeader >= 0);
    assertTrue(reservation > cryptoHeader);
    assertTrue(page > reservation);
    assertTrue(manifest > page);

    int[] partialLengths = {
      cryptoHeader + 8, reservation + 8, page + 32, manifest - 1, manifest + 32
    };
    for (int partialLength : partialLengths) {
      Files.write(file.toPath(), Arrays.copyOf(complete, partialLength));
      assertThrows(
          Exception.class, () -> new TsFileSequenceReader(file.getAbsolutePath(), secureConfig));
    }
    Files.write(file.toPath(), complete);
    assertEquals(300, readAndValidate(secureConfig));
  }

  @Test
  public void testForceAppendCreatesFreshGenerationAndEpoch() throws Exception {
    AuthenticatedTsFileConfig secureConfig = secureConfig(MASTER_KEY);
    writeNonAlignedFile(secureConfig);
    AuthenticatedFileManifest firstManifest;
    byte[] fileId;
    int firstNonceDomain;
    try (TsFileSequenceReader reader =
        new TsFileSequenceReader(file.getAbsolutePath(), secureConfig)) {
      firstManifest = reader.getAuthenticatedFileManifest();
      fileId = reader.getAuthenticatedCryptoHeader().getFileId();
      firstNonceDomain = reader.getAuthenticatedEpochReservation().getNonceDomain();
      assertEquals(1, firstManifest.getManifest().getGeneration());
    }

    ForceAppendTsFileWriter appendWriter = new ForceAppendTsFileWriter(file, secureConfig);
    appendWriter.doTruncate();
    try (TsFileWriter writer = new TsFileWriter(appendWriter)) {
      writer.registerTimeseries(
          new Path(DEVICE),
          new MeasurementSchema(
              "temperature", TSDataType.INT32, TSEncoding.TS_2DIFF, CompressionType.SNAPPY));
      for (int i = 300; i < 400; i++) {
        TSRecord record = new TSRecord(DEVICE, i);
        record.addTuple(new IntDataPoint("temperature", i * 3));
        writer.writeRecord(record);
      }
    }

    assertEquals(400, readAndValidate(secureConfig));
    try (TsFileSequenceReader reader =
        new TsFileSequenceReader(file.getAbsolutePath(), secureConfig)) {
      AuthenticatedFileManifest secondManifest = reader.getAuthenticatedFileManifest();
      assertEquals(2, secondManifest.getManifest().getGeneration());
      assertArrayEquals(fileId, reader.getAuthenticatedCryptoHeader().getFileId());
      assertArrayEquals(
          firstManifest.getManifestRoot(), secondManifest.getManifest().getPreviousManifestRoot());
      assertTrue(
          secondManifest.getManifest().getTotalPageCount()
              > firstManifest.getManifest().getTotalPageCount());
      assertEquals(2, reader.getAuthenticatedEpochReservation().getKeyEpoch());
      assertNotEquals(firstNonceDomain, reader.getAuthenticatedEpochReservation().getNonceDomain());
    }
    AuthenticatedNonceAudit appendAudit =
        AuthenticatedTsFileInspector.inspect(file, secureConfig).getNonceAudit();
    assertTrue(appendAudit.isUnique());
    assertEquals(2, appendAudit.getUseCount(AuthenticatedNonceAudit.Purpose.RESERVATION));
    assertEquals(2, appendAudit.getKeyEpochCount());
  }

  @Test
  public void testInterruptedForceAppendPreservesLastCompleteFile() throws Exception {
    AuthenticatedTsFileConfig secureConfig = secureConfig(MASTER_KEY);
    writeNonAlignedFile(secureConfig);
    byte[] before = Files.readAllBytes(file.toPath());

    ForceAppendTsFileWriter appendWriter = new ForceAppendTsFileWriter(file, secureConfig);
    appendWriter.doTruncate();
    appendWriter.close();

    assertArrayEquals(before, Files.readAllBytes(file.toPath()));
    assertEquals(300, readAndValidate(secureConfig));
    try (TsFileSequenceReader reader =
        new TsFileSequenceReader(file.getAbsolutePath(), secureConfig)) {
      assertEquals(1, reader.getAuthenticatedFileManifest().getManifest().getGeneration());
      assertEquals(1, reader.getAuthenticatedEpochReservation().getKeyEpoch());
    }
  }

  @Test
  public void testMetadataOnlyRootDekRewrapKeepsPageCiphertext() throws Exception {
    AuthenticatedTsFileConfig originalConfig = secureConfig(MASTER_KEY);
    AuthenticatedTsFileConfig replacementConfig =
        secureConfig("replacement-authenticated-master-key".getBytes(StandardCharsets.UTF_8));
    writeNonAlignedFile(originalConfig);
    byte[] before = Files.readAllBytes(file.toPath());
    AuthenticatedFileManifest originalManifest;
    try (TsFileSequenceReader reader =
        new TsFileSequenceReader(file.getAbsolutePath(), originalConfig)) {
      originalManifest = reader.getAuthenticatedFileManifest();
    }

    AuthenticatedTsFileKeyRewrapper.rewrap(file, originalConfig, replacementConfig);

    assertThrows(
        Exception.class, () -> new TsFileSequenceReader(file.getAbsolutePath(), originalConfig));
    assertEquals(300, readAndValidate(replacementConfig));
    byte[] after = Files.readAllBytes(file.toPath());
    try (TsFileSequenceReader reader =
        new TsFileSequenceReader(file.getAbsolutePath(), replacementConfig)) {
      AuthenticatedFileManifest replacementManifest = reader.getAuthenticatedFileManifest();
      assertEquals(2, reader.getAuthenticatedCryptoHeader().getHeaderKeyEpoch());
      assertEquals(2, replacementManifest.getManifest().getGeneration());
      assertEquals(2, reader.getAuthenticatedEpochReservation().getKeyEpoch());
      assertEquals(
          originalManifest.getManifest().getTotalPageCount(),
          replacementManifest.getManifest().getTotalPageCount());
      for (org.apache.tsfile.encrypt.segment.FileManifestV1.PageRecord page :
          originalManifest.getManifest().getPages()) {
        int start = Math.toIntExact(page.getBodyOffset());
        int end = Math.toIntExact(page.getBodyOffset() + page.getBodyLength());
        assertArrayEquals(
            Arrays.copyOfRange(before, start, end), Arrays.copyOfRange(after, start, end));
      }
    }
    AuthenticatedNonceAudit rewrapAudit =
        AuthenticatedTsFileInspector.inspect(file, replacementConfig).getNonceAudit();
    assertTrue(rewrapAudit.isUnique());
    assertEquals(1, rewrapAudit.getUseCount(AuthenticatedNonceAudit.Purpose.RESERVATION));
    assertEquals(2, rewrapAudit.getKeyEpochCount());
  }

  @Test
  public void testStrictInspectorAuthenticatesEveryCommittedPage() throws Exception {
    AuthenticatedTsFileConfig secureConfig = secureConfig(MASTER_KEY);
    writeNonAlignedFile(secureConfig);

    AuthenticatedTsFileInspector.Report report =
        AuthenticatedTsFileInspector.inspect(file, secureConfig);
    assertTrue(report.isCompleteAndVerified());
    assertEquals(TSFileConfig.VERSION_NUMBER_V5, report.getFileVersion());
    assertEquals(report.getPageCount(), report.getVerifiedPageCount());
    assertEquals(1, report.getManifestGeneration());
    assertEquals(1, report.getHeaderKeyEpoch());
    assertEquals(1, report.getDataKeyEpoch());
    assertEquals(7, report.getExternalGeneration());
    assertEquals(
        AuthenticatedTsFileInspector.RollbackProtection.EXTERNAL_GENERATION,
        report.getRollbackProtection());
    assertTrue(report.getNonceAudit().isUnique());
    assertEquals(0, report.getNonceAudit().getDuplicateCount());
    assertTrue(report.getNonceAudit().getTotalUseCount() > report.getSegmentCount());
    assertTrue(report.toJson().contains("\"completeAndVerified\":true"));
    assertTrue(report.toJson().contains("\"nonceUnique\":true"));
    assertTrue(!report.toJson().contains(new String(MASTER_KEY, StandardCharsets.UTF_8)));
  }

  @Test
  public void testRewrapAfterAppendReplacesLatestEpochWithoutMovingPages() throws Exception {
    AuthenticatedTsFileConfig originalConfig = secureConfig(MASTER_KEY);
    AuthenticatedTsFileConfig replacementConfig =
        secureConfig("post-append-replacement-master-key".getBytes(StandardCharsets.UTF_8));
    writeNonAlignedFile(originalConfig);
    appendRows(originalConfig, 300, 400);
    byte[] before = Files.readAllBytes(file.toPath());
    AuthenticatedFileManifest beforeManifest;
    try (TsFileSequenceReader reader =
        new TsFileSequenceReader(file.getAbsolutePath(), originalConfig)) {
      beforeManifest = reader.getAuthenticatedFileManifest();
      assertEquals(2, beforeManifest.getManifest().getGeneration());
      assertEquals(2, reader.getAuthenticatedEpochReservation().getKeyEpoch());
    }

    AuthenticatedTsFileKeyRewrapper.rewrap(file, originalConfig, replacementConfig);

    assertEquals(400, readAndValidate(replacementConfig));
    byte[] after = Files.readAllBytes(file.toPath());
    try (TsFileSequenceReader reader =
        new TsFileSequenceReader(file.getAbsolutePath(), replacementConfig)) {
      AuthenticatedFileManifest afterManifest = reader.getAuthenticatedFileManifest();
      assertEquals(3, afterManifest.getManifest().getGeneration());
      assertEquals(3, reader.getAuthenticatedEpochReservation().getKeyEpoch());
      assertEquals(
          beforeManifest.getManifest().getStandardMetadataOffset(),
          afterManifest.getManifest().getStandardMetadataOffset());
      for (org.apache.tsfile.encrypt.segment.FileManifestV1.PageRecord page :
          beforeManifest.getManifest().getPages()) {
        int start = Math.toIntExact(page.getBodyOffset());
        int end = Math.toIntExact(page.getBodyOffset() + page.getBodyLength());
        assertArrayEquals(
            Arrays.copyOfRange(before, start, end), Arrays.copyOfRange(after, start, end));
      }
    }
    AuthenticatedNonceAudit appendRewrapAudit =
        AuthenticatedTsFileInspector.inspect(file, replacementConfig).getNonceAudit();
    assertTrue(appendRewrapAudit.isUnique());
    assertEquals(2, appendRewrapAudit.getUseCount(AuthenticatedNonceAudit.Purpose.RESERVATION));
    assertEquals(3, appendRewrapAudit.getKeyEpochCount());
  }

  @Test
  public void testRepeatedAppendAndRewrapPreservesNonceUniqueness() throws Exception {
    AuthenticatedTsFileConfig currentConfig = secureConfig(MASTER_KEY);
    writeNonAlignedFile(currentConfig);
    int cycles = Integer.getInteger("confidential.lifecycle.stress.cycles", 3);
    long seed = Long.getLong("confidential.lifecycle.stress.seed", 20260729L);
    if (cycles <= 0) {
      throw new IllegalArgumentException("lifecycle stress cycles must be positive");
    }
    String outputProperty = System.getProperty("confidential.lifecycle.stress.output", "").trim();
    java.nio.file.Path output =
        outputProperty.isEmpty() ? null : java.nio.file.Path.of(outputProperty).toAbsolutePath();
    if (output != null) {
      java.nio.file.Path parent = output.getParent();
      if (parent != null) {
        Files.createDirectories(parent);
      }
      Files.writeString(
          output,
          "cycle,seed,rows,manifest_generation,key_epoch_count,reservation_count,"
              + "nonce_unique,page_ciphertext_preserved,result_verified\n",
          StandardOpenOption.CREATE,
          StandardOpenOption.TRUNCATE_EXISTING);
    }
    int rowEnd = 300;
    for (int cycle = 0; cycle < cycles; cycle++) {
      appendRows(currentConfig, rowEnd, rowEnd + 10);
      rowEnd += 10;
      AuthenticatedNonceAudit afterAppend =
          AuthenticatedTsFileInspector.inspect(file, currentConfig).getNonceAudit();
      assertTrue(afterAppend.isUnique());
      assertEquals(cycle + 2, afterAppend.getUseCount(AuthenticatedNonceAudit.Purpose.RESERVATION));

      byte[] beforeRewrap = Files.readAllBytes(file.toPath());
      AuthenticatedFileManifest beforeManifest;
      try (TsFileSequenceReader reader =
          new TsFileSequenceReader(file.getAbsolutePath(), currentConfig)) {
        beforeManifest = reader.getAuthenticatedFileManifest();
      }

      AuthenticatedTsFileConfig replacementConfig =
          secureConfig(
              ("append-rewrap-cycle-master-key-" + seed + "-" + cycle)
                  .getBytes(StandardCharsets.UTF_8));
      AuthenticatedTsFileConfig previousConfig = currentConfig;
      AuthenticatedTsFileKeyRewrapper.rewrap(file, previousConfig, replacementConfig);
      assertThrows(
          Exception.class, () -> new TsFileSequenceReader(file.getAbsolutePath(), previousConfig));
      currentConfig = replacementConfig;

      AuthenticatedTsFileInspector.Report report =
          AuthenticatedTsFileInspector.inspect(file, currentConfig);
      assertTrue(report.isCompleteAndVerified());
      assertTrue(report.getNonceAudit().isUnique());
      assertEquals(
          cycle + 2,
          report.getNonceAudit().getUseCount(AuthenticatedNonceAudit.Purpose.RESERVATION));
      assertEquals(1 + (cycle + 1) * 2, report.getNonceAudit().getKeyEpochCount());
      assertEquals(1 + (cycle + 1) * 2, report.getManifestGeneration());
      byte[] afterRewrap = Files.readAllBytes(file.toPath());
      for (org.apache.tsfile.encrypt.segment.FileManifestV1.PageRecord page :
          beforeManifest.getManifest().getPages()) {
        int start = Math.toIntExact(page.getBodyOffset());
        int end = Math.toIntExact(page.getBodyOffset() + page.getBodyLength());
        assertArrayEquals(
            Arrays.copyOfRange(beforeRewrap, start, end),
            Arrays.copyOfRange(afterRewrap, start, end));
      }
      assertEquals(rowEnd, readAndValidate(currentConfig));
      if (output != null) {
        Files.writeString(
            output,
            String.format(
                java.util.Locale.ROOT,
                "%d,%d,%d,%d,%d,%d,true,true,true%n",
                cycle,
                seed,
                rowEnd,
                report.getManifestGeneration(),
                report.getNonceAudit().getKeyEpochCount(),
                report.getNonceAudit().getUseCount(AuthenticatedNonceAudit.Purpose.RESERVATION)),
            StandardOpenOption.APPEND);
      }
    }
    assertEquals(rowEnd, readAndValidate(currentConfig));
  }

  @Test
  public void testClosingConfigurationDestroysMasterKeyCapability() {
    AuthenticatedTsFileConfig secureConfig = secureConfig(MASTER_KEY);
    secureConfig.close();
    assertThrows(SecureFormatException.class, secureConfig::getMasterKey);
  }

  @Test
  public void testWholePageRetainsDirectColumnExecution() throws Exception {
    InMemorySecureTelemetry telemetry = new InMemorySecureTelemetry();
    AuthenticatedTsFileConfig secureConfig =
        AuthenticatedTsFileConfig.builder(MASTER_KEY)
            .telemetry(telemetry)
            .externalGeneration(7)
            .fileEpoch(11)
            .segmentLayoutMode(SegmentLayoutMode.FORCE_WHOLE_PAGE)
            .build();
    writeNonAlignedFile(secureConfig);

    try (TsFileSequenceReader sequenceReader =
            new TsFileSequenceReader(file.getAbsolutePath(), secureConfig);
        TsFileReader reader = new TsFileReader(sequenceReader)) {
      QueryDataSet dataSet =
          reader.query(
              QueryExpression.create(
                  Collections.singletonList(new Path(DEVICE, "temperature", true)), null));
      int count = 0;
      while (dataSet.hasNext()) {
        assertEquals(count * 3, dataSet.next().getFields().get(0).getIntV());
        count++;
      }
      assertEquals(300, count);
      assertEquals(1, telemetry.snapshot().getObjectCount(SecureTelemetry.Event.SEGMENT_OPENED));

      AuthenticatedQueryExecutionReport report = reader.getLastQueryExecutionReport();
      assertEquals(
          AuthenticatedQueryExecutionReport.Mode.AUTHENTICATED_SELECTIVE_DIRECT, report.getMode());
      assertEquals(
          AuthenticatedQueryExecutionReport.StorageLayout.PAGE_PRESERVING,
          report.getStorageLayout());
      assertEquals(
          AuthenticatedQueryExecutionReport.AuthenticationReadMode.PAGE_AUTHENTICATED,
          report.getAuthenticationReadMode());
      assertEquals(AuthenticatedQueryExecutionReport.OperatorMode.DIRECT, report.getOperatorMode());
      assertEquals(
          AuthenticatedQueryExecutionReport.FallbackReason.NONE, report.getFallbackReason());
    }
  }

  @Test
  public void testRestorableWriterCreatesAndReopensCompleteAuthenticatedFile() throws Exception {
    AuthenticatedTsFileConfig secureConfig = secureConfig(MASTER_KEY);
    try (TsFileWriter writer = new TsFileWriter(new RestorableTsFileIOWriter(file, secureConfig))) {
      writer.registerTimeseries(
          new Path(DEVICE),
          new MeasurementSchema(
              "temperature", TSDataType.INT32, TSEncoding.TS_2DIFF, CompressionType.SNAPPY));
      TSRecord record = new TSRecord(DEVICE, 0);
      record.addTuple(new IntDataPoint("temperature", 0));
      writer.writeRecord(record);
    }

    assertEquals(1, readAndValidate(secureConfig));
    try (RestorableTsFileIOWriter reopened = new RestorableTsFileIOWriter(file, secureConfig)) {
      assertFalse(reopened.hasCrashed());
      assertFalse(reopened.canWrite());
    }
  }

  @Test
  public void testEmptyAuthenticatedFileCanBeRecreatedForTrustedWalReplay() throws Exception {
    AuthenticatedTsFileConfig config = secureConfig(MASTER_KEY);
    try (RestorableTsFileIOWriter initial = new RestorableTsFileIOWriter(file, config)) {
      assertTrue(initial.hasCrashed());
    }
    byte[] prefix = Files.readAllBytes(file.toPath());
    assertThrows(Exception.class, () -> new RestorableTsFileIOWriter(file, config));
    try (TsFileWriter writer =
        new TsFileWriter(AuthenticatedTsFileRepair.recreateEmptyFileForWalReplay(file, config))) {
      assertFalse(Arrays.equals(prefix, Files.readAllBytes(file.toPath())));
      writer.registerTimeseries(
          new Path("d1"), new MeasurementSchema("s1", TSDataType.INT32, TSEncoding.RLE));
      TSRecord record = new TSRecord("d1", 13);
      record.addTuple(new IntDataPoint("s1", 17));
      writer.writeRecord(record);
    }
    try (TsFileReader reader =
        new TsFileReader(new TsFileSequenceReader(file.getAbsolutePath(), config))) {
      QueryDataSet rows =
          reader.query(
              QueryExpression.create(
                  java.util.Collections.singletonList(new Path("d1", "s1", true)), null));
      assertTrue(rows.hasNext());
      org.apache.tsfile.read.common.RowRecord row = rows.next();
      assertEquals(13, row.getTimestamp());
      assertEquals(17, row.getFields().get(0).getIntV());
      assertFalse(rows.hasNext());
    }
    byte[] complete = Files.readAllBytes(file.toPath());
    assertThrows(
        Exception.class,
        () -> AuthenticatedTsFileRepair.recreateEmptyFileForWalReplay(file, config));
    assertArrayEquals(complete, Files.readAllBytes(file.toPath()));
    prefix[prefix.length - 1] ^= 1;
    Files.write(file.toPath(), prefix);
    assertThrows(
        Exception.class,
        () -> AuthenticatedTsFileRepair.recreateEmptyFileForWalReplay(file, config));
    assertArrayEquals(prefix, Files.readAllBytes(file.toPath()));
  }

  @Test
  public void testAtomicRewriteCreatesFreshFileIdentity() throws Exception {
    AuthenticatedTsFileConfig sourceConfig = secureConfig(MASTER_KEY);
    AuthenticatedTsFileConfig targetConfig =
        secureConfig("rewritten-data-key-master-material".getBytes(StandardCharsets.UTF_8));
    writeNonAlignedFile(sourceConfig);
    byte[] oldFileId;
    try (TsFileSequenceReader reader =
        new TsFileSequenceReader(file.getAbsolutePath(), sourceConfig)) {
      oldFileId = reader.getAuthenticatedCryptoHeader().getFileId();
    }

    AuthenticatedTsFileInspector.Report report =
        AuthenticatedTsFileRewriter.rewriteAtomically(
            Collections.singletonList(new AuthenticatedTsFileRewriter.Source(file, sourceConfig)),
            file,
            targetConfig,
            (sources, target) -> copyTemperatureSeries(sources.get(0), target));

    assertTrue(report.isCompleteAndVerified());
    assertTrue(!Arrays.equals(oldFileId, report.getFileId()));
    assertEquals(300, readAndValidate(targetConfig));
    assertThrows(
        Exception.class, () -> new TsFileSequenceReader(file.getAbsolutePath(), sourceConfig));
  }

  @Test
  public void testInterruptedRewriteLeavesCommittedSourceUntouched() throws Exception {
    AuthenticatedTsFileConfig secureConfig = secureConfig(MASTER_KEY);
    writeNonAlignedFile(secureConfig);
    byte[] before = Files.readAllBytes(file.toPath());

    assertThrows(
        IOException.class,
        () ->
            AuthenticatedTsFileRewriter.rewriteAtomically(
                Collections.singletonList(
                    new AuthenticatedTsFileRewriter.Source(file, secureConfig)),
                file,
                secureConfig,
                (sources, target) -> {
                  target.registerTimeseries(
                      new Path(DEVICE),
                      new MeasurementSchema(
                          "temperature",
                          TSDataType.INT32,
                          TSEncoding.TS_2DIFF,
                          CompressionType.SNAPPY));
                  TSRecord record = new TSRecord(DEVICE, 0);
                  record.addTuple(new IntDataPoint("temperature", 0));
                  target.writeRecord(record);
                  throw new IOException();
                }));

    assertArrayEquals(before, Files.readAllBytes(file.toPath()));
    assertEquals(300, readAndValidate(secureConfig));
  }

  @Test
  public void testRepairAssessmentNeverMutatesOrSilentlyTruncatesCorruption() throws Exception {
    AuthenticatedTsFileConfig secureConfig = secureConfig(MASTER_KEY);
    writeNonAlignedFile(secureConfig);
    byte[] tampered = Files.readAllBytes(file.toPath());
    int container = find(tampered, "ASC1");
    tampered[container + 64] ^= 1;
    Files.write(file.toPath(), tampered);

    AuthenticatedTsFileRepair.Assessment assessment =
        AuthenticatedTsFileRepair.assess(file, secureConfig);

    assertEquals(
        AuthenticatedTsFileRepair.Status.REWRITE_FROM_TRUSTED_SOURCE_REQUIRED,
        assessment.getStatus());
    assertEquals(SecureFormatError.AUTHENTICATION_FAILED, assessment.getFailure());
    assertTrue(!assessment.hasVerifiedReport());
    assertArrayEquals(tampered, Files.readAllBytes(file.toPath()));
    assertThrows(
        IllegalArgumentException.class,
        () ->
            AuthenticatedTsFileRepair.rewriteFromTrustedSources(
                null,
                Collections.singletonList(
                    new AuthenticatedTsFileRewriter.Source(file, secureConfig)),
                file,
                secureConfig,
                (sources, target) -> copyTemperatureSeries(sources.get(0), target)));
    assertArrayEquals(tampered, Files.readAllBytes(file.toPath()));
  }

  @Test
  public void testMultiSourceCompactionRewritesLogicalDataUnderFreshIdentity() throws Exception {
    AuthenticatedTsFileConfig sourceConfig = secureConfig(MASTER_KEY);
    AuthenticatedTsFileConfig targetConfig =
        secureConfig("compaction-target-master-material".getBytes(StandardCharsets.UTF_8));
    File secondSource = File.createTempFile("tsfile-authenticated-source-", ".tsfile");
    File target = File.createTempFile("tsfile-authenticated-compacted-", ".tsfile");
    try {
      writeNonAlignedFile(sourceConfig);
      writeNonAlignedRange(secondSource, sourceConfig, 300, 400);

      AuthenticatedTsFileInspector.Report report =
          AuthenticatedTsFileRewriter.rewriteAtomically(
              Arrays.asList(
                  new AuthenticatedTsFileRewriter.Source(file, sourceConfig),
                  new AuthenticatedTsFileRewriter.Source(secondSource, sourceConfig)),
              target,
              targetConfig,
              (sources, writer) -> {
                registerTemperatureSeries(writer);
                for (TsFileSequenceReader source : sources) {
                  appendTemperatureSeries(source, writer);
                }
              });

      assertTrue(report.isCompleteAndVerified());
      assertEquals(400, readAndValidate(target, targetConfig));
      assertEquals(300, readAndValidate(sourceConfig));
    } finally {
      Files.deleteIfExists(secondSource.toPath());
      Files.deleteIfExists(target.toPath());
    }
  }

  private static void copyTemperatureSeries(TsFileSequenceReader source, TsFileWriter target)
      throws IOException, WriteProcessException {
    registerTemperatureSeries(target);
    appendTemperatureSeries(source, target);
  }

  private static void registerTemperatureSeries(TsFileWriter target) throws WriteProcessException {
    target.registerTimeseries(
        new Path(DEVICE),
        new MeasurementSchema(
            "temperature", TSDataType.INT32, TSEncoding.TS_2DIFF, CompressionType.SNAPPY));
  }

  private static void appendTemperatureSeries(TsFileSequenceReader source, TsFileWriter target)
      throws IOException, WriteProcessException {
    TsFileReader logicalReader = new TsFileReader(source);
    QueryDataSet dataSet =
        logicalReader.query(
            QueryExpression.create(
                Collections.singletonList(new Path(DEVICE, "temperature", true)), null));
    while (dataSet.hasNext()) {
      org.apache.tsfile.read.common.RowRecord row = dataSet.next();
      TSRecord record = new TSRecord(DEVICE, row.getTimestamp());
      record.addTuple(new IntDataPoint("temperature", row.getFields().get(0).getIntV()));
      target.writeRecord(record);
    }
  }

  private void appendRows(AuthenticatedTsFileConfig secureConfig, int start, int end)
      throws Exception {
    ForceAppendTsFileWriter appendWriter = new ForceAppendTsFileWriter(file, secureConfig);
    appendWriter.doTruncate();
    try (TsFileWriter writer = new TsFileWriter(appendWriter)) {
      writer.registerTimeseries(
          new Path(DEVICE),
          new MeasurementSchema(
              "temperature", TSDataType.INT32, TSEncoding.TS_2DIFF, CompressionType.SNAPPY));
      for (int i = start; i < end; i++) {
        TSRecord record = new TSRecord(DEVICE, i);
        record.addTuple(new IntDataPoint("temperature", i * 3));
        writer.writeRecord(record);
      }
    }
  }

  private void writeNonAlignedFile(AuthenticatedTsFileConfig secureConfig)
      throws IOException, WriteProcessException {
    writeNonAlignedRange(file, secureConfig, 0, 300);
  }

  private static void writeNonAlignedRange(
      File target, AuthenticatedTsFileConfig secureConfig, int start, int end)
      throws IOException, WriteProcessException {
    try (TsFileWriter writer = new TsFileWriter(target, secureConfig)) {
      writer.registerTimeseries(
          new Path(DEVICE),
          new MeasurementSchema(
              "temperature", TSDataType.INT32, TSEncoding.TS_2DIFF, CompressionType.SNAPPY));
      for (int i = start; i < end; i++) {
        TSRecord record = new TSRecord(DEVICE, i);
        record.addTuple(new IntDataPoint("temperature", i * 3));
        writer.writeRecord(record);
      }
    }
  }

  private int readAndValidate(AuthenticatedTsFileConfig secureConfig) throws IOException {
    return readAndValidate(file, secureConfig);
  }

  private static int readAndValidate(File source, AuthenticatedTsFileConfig secureConfig)
      throws IOException {
    try (TsFileSequenceReader sequenceReader =
            new TsFileSequenceReader(source.getAbsolutePath(), secureConfig);
        TsFileReader reader = new TsFileReader(sequenceReader)) {
      QueryDataSet dataSet =
          reader.query(
              QueryExpression.create(
                  Collections.singletonList(new Path(DEVICE, "temperature", true)), null));
      int count = 0;
      while (dataSet.hasNext()) {
        assertEquals(count * 3, dataSet.next().getFields().get(0).getIntV());
        count++;
      }
      return count;
    }
  }

  private static AuthenticatedTsFileConfig secureConfig(byte[] key) {
    return AuthenticatedTsFileConfig.builder(key).externalGeneration(7).fileEpoch(11).build();
  }

  private static SecureFormatException secureFormatFailure(Throwable failure) {
    Throwable cursor = failure;
    while (cursor != null && !(cursor instanceof SecureFormatException)) {
      cursor = cursor.getCause();
    }
    assertTrue(cursor instanceof SecureFormatException);
    return (SecureFormatException) cursor;
  }

  private static boolean contains(byte[] bytes, String value) {
    return find(bytes, value) >= 0;
  }

  private static int find(byte[] bytes, String value) {
    return find(bytes, value, 0);
  }

  private static int find(byte[] bytes, String value, int startOffset) {
    byte[] target = value.getBytes(StandardCharsets.US_ASCII);
    for (int offset = startOffset; offset <= bytes.length - target.length; offset++) {
      boolean matches = true;
      for (int index = 0; index < target.length; index++) {
        matches &= bytes[offset + index] == target[index];
      }
      if (matches) {
        return offset;
      }
    }
    return -1;
  }
}
