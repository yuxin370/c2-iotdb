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

package org.apache.tsfile.tools;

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

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

public class AuthenticatedTsFileConvertToolTest {

  private static final String KEY_HEX = "00112233445566778899aabbccddeeff";
  private static final byte[] KEY = AuthenticatedTsFileToolSupport.decodeHex(KEY_HEX);
  private static final IDeviceID DEVICE =
      IDeviceID.Factory.DEFAULT_FACTORY.create("root.converter.d1");

  @Rule public TemporaryFolder temporaryFolder = new TemporaryFolder();

  @Test
  public void testConvertsCorpusAndPreservesResourceSidecar() throws Exception {
    File inputRoot = temporaryFolder.newFolder("input");
    File nested = new File(inputRoot, "root.converter/0/0");
    assertTrue(nested.mkdirs());
    File source = new File(nested, "source.tsfile");
    writeSource(source);
    Files.writeString(
        new File(nested, "source.tsfile.resource").toPath(), "resource", StandardCharsets.UTF_8);

    for (String layout : List.of("PAGE_PRESERVING", "SELECTIVE")) {
      File outputRoot = new File(temporaryFolder.getRoot(), "output-" + layout);
      AuthenticatedTsFileConvertTool.run(
          new String[] {
            "--input",
            inputRoot.getAbsolutePath(),
            "--output",
            outputRoot.getAbsolutePath(),
            "--layout",
            layout,
            "--threads",
            "2"
          },
          ignored -> KEY_HEX);

      File target = new File(outputRoot, "root.converter/0/0/source.tsfile");
      assertTrue(target.isFile());
      assertEquals(
          "resource",
          Files.readString(
              new File(outputRoot, "root.converter/0/0/source.tsfile.resource").toPath(),
              StandardCharsets.UTF_8));
      SegmentLayoutMode segmentLayout =
          layout.equals("PAGE_PRESERVING")
              ? SegmentLayoutMode.FORCE_WHOLE_PAGE
              : SegmentLayoutMode.FORCE_SEGMENTED;
      try (AuthenticatedTsFileConfig config =
          AuthenticatedTsFileConfig.builder(KEY).segmentLayoutMode(segmentLayout).build()) {
        assertEquals(readValues(source, null), readValues(target, config));
      }
    }

    File singleOutput = new File(temporaryFolder.getRoot(), "single-output.tsfile");
    AuthenticatedTsFileConvertTool.run(
        new String[] {
          "--input",
          source.getAbsolutePath(),
          "--output",
          singleOutput.getAbsolutePath(),
          "--layout",
          "PAGE_PRESERVING"
        },
        ignored -> KEY_HEX);
    assertTrue(singleOutput.isFile());
    assertTrue(new File(temporaryFolder.getRoot(), "single-output.tsfile.resource").isFile());
  }

  @Test
  public void testEmptyPlaceholderRequiresExplicitOptIn() throws Exception {
    File inputRoot = temporaryFolder.newFolder("empty-input");
    File source = new File(inputRoot, "source.tsfile");
    writeSource(source);
    assertTrue(new File(inputRoot, "empty.tsfile").createNewFile());
    File rejectedOutput = new File(temporaryFolder.getRoot(), "rejected-output");

    assertThrows(
        IllegalArgumentException.class,
        () ->
            AuthenticatedTsFileConvertTool.run(
                new String[] {
                  "--input",
                  inputRoot.getAbsolutePath(),
                  "--output",
                  rejectedOutput.getAbsolutePath(),
                  "--layout",
                  "PAGE_PRESERVING"
                },
                ignored -> KEY_HEX));
    assertFalse(rejectedOutput.exists());

    File acceptedOutput = new File(temporaryFolder.getRoot(), "accepted-output");
    AuthenticatedTsFileConvertTool.run(
        new String[] {
          "--input",
          inputRoot.getAbsolutePath(),
          "--output",
          acceptedOutput.getAbsolutePath(),
          "--layout",
          "PAGE_PRESERVING",
          "--ignore-empty-files"
        },
        ignored -> KEY_HEX);
    assertTrue(new File(acceptedOutput, "source.tsfile").isFile());
    assertFalse(new File(acceptedOutput, "empty.tsfile").exists());
  }

  @Test
  public void testSelectiveLogicalPositionCapChangesOnlySegmentGranularity() throws Exception {
    File source = new File(temporaryFolder.getRoot(), "granularity-source.tsfile");
    writeSource(source);
    File adaptive = new File(temporaryFolder.getRoot(), "granularity-adaptive.tsfile");
    File fine = new File(temporaryFolder.getRoot(), "granularity-fine.tsfile");
    AuthenticatedTsFileConvertTool.run(
        new String[] {
          "--input", source.getAbsolutePath(),
          "--output", adaptive.getAbsolutePath(),
          "--layout", "SELECTIVE"
        },
        ignored -> KEY_HEX);
    AuthenticatedTsFileConvertTool.run(
        new String[] {
          "--input",
          source.getAbsolutePath(),
          "--output",
          fine.getAbsolutePath(),
          "--layout",
          "SELECTIVE",
          "--segment-logical-positions",
          "32"
        },
        ignored -> KEY_HEX);

    try (AuthenticatedTsFileConfig config =
        AuthenticatedTsFileConfig.builder(KEY)
            .segmentLayoutMode(SegmentLayoutMode.FORCE_SEGMENTED)
            .build()) {
      assertTrue(
          AuthenticatedTsFileInspector.inspect(fine, config).getSegmentCount()
              > AuthenticatedTsFileInspector.inspect(adaptive, config).getSegmentCount());
      assertEquals(readValues(source, null), readValues(fine, config));
    }

    assertThrows(
        IllegalArgumentException.class,
        () ->
            AuthenticatedTsFileConvertTool.run(
                new String[] {
                  "--input",
                  source.getAbsolutePath(),
                  "--output",
                  new File(temporaryFolder.getRoot(), "invalid-granularity.tsfile")
                      .getAbsolutePath(),
                  "--layout",
                  "PAGE_PRESERVING",
                  "--segment-logical-positions",
                  "32"
                },
                ignored -> KEY_HEX));
  }

  private static void writeSource(File file) throws Exception {
    try (TsFileWriter writer = new TsFileWriter(file)) {
      writer.registerTimeseries(
          new Path(DEVICE),
          new MeasurementSchema("s1", TSDataType.INT32, TSEncoding.RLE, CompressionType.SNAPPY));
      for (int index = 0; index < 300; index++) {
        TSRecord record = new TSRecord(DEVICE, index);
        record.addTuple(new IntDataPoint("s1", index / 20));
        writer.writeRecord(record);
      }
    }
  }

  private static List<String> readValues(File file, AuthenticatedTsFileConfig config)
      throws Exception {
    try (TsFileSequenceReader sequenceReader =
            config == null
                ? new TsFileSequenceReader(file.getAbsolutePath())
                : new TsFileSequenceReader(file.getAbsolutePath(), config);
        TsFileReader reader = new TsFileReader(sequenceReader)) {
      QueryDataSet result =
          reader.query(
              QueryExpression.create(
                  Collections.singletonList(new Path(DEVICE, "s1", true)), null));
      List<String> rows = new ArrayList<>();
      while (result.hasNext()) {
        rows.add(result.next().toString());
      }
      return rows;
    }
  }
}
