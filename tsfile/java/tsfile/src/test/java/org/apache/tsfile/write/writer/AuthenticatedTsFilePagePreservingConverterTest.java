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

package org.apache.tsfile.write.writer;

import org.apache.tsfile.encrypt.segment.AuthenticatedTsFileConfig;
import org.apache.tsfile.encrypt.segment.SegmentLayoutMode;
import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.file.metadata.IDeviceID;
import org.apache.tsfile.file.metadata.enums.CompressionType;
import org.apache.tsfile.file.metadata.enums.TSEncoding;
import org.apache.tsfile.read.AuthenticatedTsFileInspector;
import org.apache.tsfile.read.TsFileReader;
import org.apache.tsfile.read.TsFileSequenceReader;
import org.apache.tsfile.read.common.Path;
import org.apache.tsfile.read.expression.QueryExpression;
import org.apache.tsfile.read.query.dataset.QueryDataSet;
import org.apache.tsfile.write.TsFileWriter;
import org.apache.tsfile.write.record.TSRecord;
import org.apache.tsfile.write.record.datapoint.IntDataPoint;
import org.apache.tsfile.write.schema.MeasurementSchema;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

public class AuthenticatedTsFilePagePreservingConverterTest {

  private static final IDeviceID DEVICE =
      IDeviceID.Factory.DEFAULT_FACTORY.create("root.converter.d1");
  private File source;
  private File target;
  private AuthenticatedTsFileConfig secureConfig;

  @Before
  public void setUp() throws Exception {
    source = Files.createTempFile("page-preserving-source-", ".tsfile").toFile();
    target = Files.createTempFile("page-preserving-target-", ".tsfile").toFile();
    Files.delete(target.toPath());
    secureConfig =
        AuthenticatedTsFileConfig.builder(
                "page-preserving-test-master-key".getBytes(StandardCharsets.UTF_8))
            .segmentLayoutMode(SegmentLayoutMode.FORCE_WHOLE_PAGE)
            .build();
  }

  @After
  public void tearDown() throws Exception {
    secureConfig.close();
    Files.deleteIfExists(source.toPath());
    Files.deleteIfExists(target.toPath());
  }

  @Test
  public void testReframedAlignedRlePagesRetainLegacyReadability() throws Exception {
    try (TsFileWriter writer = new TsFileWriter(source)) {
      writer.registerAlignedTimeseries(
          DEVICE,
          Collections.singletonList(
              new MeasurementSchema("s1", TSDataType.FLOAT, TSEncoding.RLE, CompressionType.LZ4)));
      for (int i = 0; i < 8192; i++) {
        TSRecord record = new TSRecord(DEVICE, i);
        record.addTuple(new org.apache.tsfile.write.record.datapoint.FloatDataPoint("s1", i / 4));
        writer.writeRecord(record);
      }
    }
    try (AuthenticatedTsFileConfig config =
        AuthenticatedTsFileConfig.builder(
                "page-preserving-test-master-key".getBytes(StandardCharsets.UTF_8))
            .segmentLayoutMode(SegmentLayoutMode.FORCE_SEGMENTED)
            .segmentTargetLogicalPositions(256)
            .build()) {
      AuthenticatedTsFilePagePreservingConverter.convertEncodedPages(
          source, target, config, SegmentLayoutMode.FORCE_SEGMENTED);
      assertEquals(readValues(source, null), readValues(target, config));
      try (TsFileSequenceReader reader = new TsFileSequenceReader(target.toString(), config)) {
        int row = 0;
        for (var metadata : reader.getAlignedChunkMetadata(DEVICE, true)) {
          var time =
              reader.readMemChunk(
                  (org.apache.tsfile.file.metadata.ChunkMetadata) metadata.getTimeChunkMetadata());
          var value =
              reader.readMemChunk(
                  (org.apache.tsfile.file.metadata.ChunkMetadata)
                      metadata.getValueChunkMetadataList().get(0));
          var chunk =
              new org.apache.tsfile.read.reader.chunk.AlignedChunkReader(
                  time, Collections.singletonList(value));
          for (var page : chunk.loadPageReaderList()) {
            page.initTsBlockBuilder(Collections.singletonList(TSDataType.FLOAT));
            var block = page.getAllSatisfiedData();
            for (int i = 0; i < block.getPositionCount(); i++, row++) {
              assertEquals(row, block.getTimeByIndex(i));
              assertEquals(row / 4, block.getColumn(0).getFloat(i), 0.0F);
            }
          }
        }
        assertEquals(8192, row);
      }
    }
  }

  @Test
  public void testConvertsCompressedPagesWithoutChangingLogicalResults() throws Exception {
    writeSource();

    AuthenticatedTsFileInspector.Report report =
        AuthenticatedTsFilePagePreservingConverter.convert(source, target, secureConfig);

    assertTrue(report.isCompleteAndVerified());
    assertTrue(target.isFile());
    assertEquals(readValues(source, null), readValues(target, secureConfig));
  }

  @Test
  public void testConvertsVersionThreePagesWithoutChangingLogicalResults() throws Exception {
    File versionThreeSource =
        new File("target" + File.separator + "test-classes" + File.separator + "v3TsFile");

    AuthenticatedTsFileInspector.Report report =
        AuthenticatedTsFilePagePreservingConverter.convert(
            versionThreeSource, target, secureConfig);

    assertTrue(report.isCompleteAndVerified());
    assertEquals(
        readValues(versionThreeSource, null, new Path("d1", "s1", true)),
        readValues(target, secureConfig, new Path("d1", "s1", true)));
  }

  @Test
  public void testSelectivelyConvertsVersionThreePagesWithoutChangingLogicalResults()
      throws Exception {
    File versionThreeSource =
        new File("target" + File.separator + "test-classes" + File.separator + "v3TsFile");
    try (AuthenticatedTsFileConfig selectiveConfig =
        AuthenticatedTsFileConfig.builder(
                "selective-v3-test-master-key".getBytes(StandardCharsets.UTF_8))
            .segmentLayoutMode(SegmentLayoutMode.FORCE_SEGMENTED)
            .build()) {
      AuthenticatedTsFileInspector.Report report =
          AuthenticatedTsFileSelectiveConverter.convert(
              versionThreeSource, target, selectiveConfig);

      assertTrue(report.isCompleteAndVerified());
      assertEquals(
          readValues(versionThreeSource, null, new Path("d1", "s1", true)),
          readValues(target, selectiveConfig, new Path("d1", "s1", true)));
    }
  }

  @Test
  public void testRejectsNonPagePreservingConfigurationAndExistingTarget() throws Exception {
    writeSource();
    try (AuthenticatedTsFileConfig adaptive =
        AuthenticatedTsFileConfig.builder(
                "page-preserving-test-master-key".getBytes(StandardCharsets.UTF_8))
            .build()) {
      assertThrows(
          IllegalArgumentException.class,
          () -> AuthenticatedTsFilePagePreservingConverter.convert(source, target, adaptive));
    }

    Files.createFile(target.toPath());
    assertThrows(
        IllegalArgumentException.class,
        () -> AuthenticatedTsFilePagePreservingConverter.convert(source, target, secureConfig));
    assertEquals(0, Files.size(target.toPath()));
  }

  private void writeSource() throws Exception {
    try (TsFileWriter writer = new TsFileWriter(source)) {
      writer.registerTimeseries(
          new Path(DEVICE),
          new MeasurementSchema("s1", TSDataType.INT32, TSEncoding.RLE, CompressionType.SNAPPY));
      for (int i = 0; i < 300; i++) {
        TSRecord record = new TSRecord(DEVICE, i);
        record.addTuple(new IntDataPoint("s1", i / 20));
        writer.writeRecord(record);
      }
    }
  }

  private static List<String> readValues(File file, AuthenticatedTsFileConfig config)
      throws Exception {
    return readValues(file, config, new Path(DEVICE, "s1", true));
  }

  private static List<String> readValues(
      File file, AuthenticatedTsFileConfig config, Path selectedPath) throws Exception {
    try (TsFileSequenceReader sequenceReader =
            config == null
                ? new TsFileSequenceReader(file.getAbsolutePath())
                : new TsFileSequenceReader(file.getAbsolutePath(), config);
        TsFileReader reader = new TsFileReader(sequenceReader)) {
      QueryDataSet result =
          reader.query(QueryExpression.create(Collections.singletonList(selectedPath), null));
      List<String> rows = new ArrayList<>();
      while (result.hasNext()) {
        rows.add(result.next().toString());
      }
      return rows;
    }
  }
}
