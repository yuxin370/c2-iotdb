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

import org.apache.tsfile.common.conf.TSFileConfig;
import org.apache.tsfile.encrypt.segment.AuthenticatedTsFileConfig;
import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.file.metadata.IDeviceID;
import org.apache.tsfile.file.metadata.enums.CompressionType;
import org.apache.tsfile.file.metadata.enums.TSEncoding;
import org.apache.tsfile.read.AuthenticatedNonceAudit;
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

import org.junit.Test;

import java.io.File;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

public class AuthenticatedLifecycleFailpointTest {

  private static final byte[] ORIGINAL_KEY =
      "lifecycle-failpoint-original-key".getBytes(StandardCharsets.UTF_8);
  private static final byte[] REPLACEMENT_KEY =
      "lifecycle-failpoint-replacement".getBytes(StandardCharsets.UTF_8);
  private static final IDeviceID DEVICE =
      IDeviceID.Factory.DEFAULT_FACTORY.create("root.secure.failpoint");
  private static final int CHILD_EXIT_CODE = 93;
  private static final int EXPECTED_FAILPOINT_COUNT = 12;
  private static final String OUTPUT_PROPERTY = "confidential.lifecycle.failpoints.output";

  @Test
  public void testEveryStableLifecycleFailpointExitsInSubprocessAndKeepsCommittedTarget()
      throws Exception {
    AuthenticatedLifecycleTestFailpoint.Point[] points =
        AuthenticatedLifecycleTestFailpoint.Point.values();
    assertEquals(EXPECTED_FAILPOINT_COUNT, points.length);
    java.nio.file.Path output = configuredOutput();
    if (output != null) {
      Files.deleteIfExists(output);
    }
    List<FailpointResult> results = new ArrayList<>();
    for (AuthenticatedLifecycleTestFailpoint.Point point : points) {
      java.nio.file.Path directory = Files.createTempDirectory("ccdb-lifecycle-failpoint-");
      File target = directory.resolve("target.tsfile").toFile();
      try {
        writeRange(target, originalConfig(), 0, 20);
        Process process = startChild(target, point);
        byte[] childOutput = process.getInputStream().readAllBytes();
        int actualExitCode = process.waitFor();
        assertEquals(point.name(), CHILD_EXIT_CODE, actualExitCode);
        assertTrue(
            new String(childOutput, StandardCharsets.UTF_8)
                .contains("CCDB_TEST_FAILPOINT=" + point.name()));

        boolean replacementPublished =
            point == AuthenticatedLifecycleTestFailpoint.Point.AFTER_ATOMIC_REPLACEMENT;
        AuthenticatedTsFileInspector.Report report =
            AuthenticatedTsFileInspector.inspect(target, originalConfig());
        int expectedGeneration = replacementPublished ? 2 : 1;
        int expectedKeyEpoch = replacementPublished ? 2 : 1;
        int expectedRows = replacementPublished ? 30 : 20;
        AuthenticatedNonceAudit nonceAudit = report.getNonceAudit();
        VerificationResult verification = readAndDigestRows(target, originalConfig());
        assertTrue(report.isCompleteAndVerified());
        assertEquals(TSFileConfig.VERSION_NUMBER_V5, report.getFileVersion());
        assertEquals(expectedGeneration, report.getManifestGeneration());
        assertEquals(expectedKeyEpoch, report.getDataKeyEpoch());
        assertEquals(0, nonceAudit.getDuplicateCount());
        assertTrue(nonceAudit.getTotalUseCount() > 0);
        assertTrue(nonceAudit.isUnique());
        assertEquals(expectedRows, verification.rows);
        FailpointResult result =
            new FailpointResult(
                point.name(),
                CHILD_EXIT_CODE,
                actualExitCode,
                report.getManifestGeneration(),
                report.getDataKeyEpoch(),
                Byte.toUnsignedInt(report.getFileVersion()),
                verification.digest,
                nonceAudit.getTotalUseCount(),
                nonceAudit.getDuplicateCount(),
                nonceAudit.isUnique(),
                report.isCompleteAndVerified());
        result.assertCompleteAndVerified();
        results.add(result);
      } finally {
        try (java.util.stream.Stream<java.nio.file.Path> children = Files.list(directory)) {
          for (java.nio.file.Path child : children.toList()) {
            Files.deleteIfExists(child);
          }
        }
        Files.deleteIfExists(directory);
      }
    }
    assertEquals(EXPECTED_FAILPOINT_COUNT, results.size());
    writeStructuredResults(output, results);
  }

  public static void main(String[] arguments) throws Exception {
    if (arguments.length != 2) {
      throw new IllegalArgumentException("target and operation are required");
    }
    File target = new File(arguments[0]);
    if ("rewrap".equals(arguments[1])) {
      AuthenticatedTsFileKeyRewrapper.rewrap(target, originalConfig(), replacementConfig());
      return;
    }
    if (!"append".equals(arguments[1])) {
      throw new IllegalArgumentException("unknown lifecycle operation");
    }
    ForceAppendTsFileWriter appendWriter = new ForceAppendTsFileWriter(target, originalConfig());
    appendWriter.doTruncate();
    try (TsFileWriter writer = new TsFileWriter(appendWriter)) {
      register(writer);
      for (int position = 20; position < 30; position++) {
        write(writer, position);
      }
    }
  }

  private static Process startChild(File target, AuthenticatedLifecycleTestFailpoint.Point point)
      throws Exception {
    String javaExecutable =
        java.nio.file.Path.of(System.getProperty("java.home"), "bin", "java").toString();
    String classPath =
        System.getProperty("surefire.test.class.path", System.getProperty("java.class.path"));
    String operation =
        point == AuthenticatedLifecycleTestFailpoint.Point.BEFORE_CRYPTO_HEADER_FORCE
                || point == AuthenticatedLifecycleTestFailpoint.Point.AFTER_CRYPTO_HEADER_FORCE
            ? "rewrap"
            : "append";
    List<String> command = new ArrayList<>();
    Collections.addAll(
        command,
        javaExecutable,
        "-cp",
        classPath,
        "-D" + AuthenticatedLifecycleTestFailpoint.ENABLED_PROPERTY + "=true",
        "-D" + AuthenticatedLifecycleTestFailpoint.POINT_PROPERTY + "=" + point.name(),
        "-D" + AuthenticatedLifecycleTestFailpoint.EXIT_CODE_PROPERTY + "=" + CHILD_EXIT_CODE,
        AuthenticatedLifecycleFailpointTest.class.getName(),
        target.getAbsolutePath(),
        operation);
    return new ProcessBuilder(command).redirectErrorStream(true).start();
  }

  private static void writeRange(
      File target, AuthenticatedTsFileConfig config, int startInclusive, int endExclusive)
      throws Exception {
    try (TsFileWriter writer = new TsFileWriter(target, config)) {
      register(writer);
      for (int position = startInclusive; position < endExclusive; position++) {
        write(writer, position);
      }
    }
  }

  private static void register(TsFileWriter writer) throws Exception {
    writer.registerTimeseries(
        new Path(DEVICE),
        new MeasurementSchema(
            "value", TSDataType.INT32, TSEncoding.TS_2DIFF, CompressionType.SNAPPY));
  }

  private static void write(TsFileWriter writer, int position) throws Exception {
    TSRecord record = new TSRecord(DEVICE, position);
    record.addTuple(new IntDataPoint("value", position * 3));
    writer.writeRecord(record);
  }

  private static VerificationResult readAndDigestRows(File target, AuthenticatedTsFileConfig config)
      throws Exception {
    MessageDigest digest = MessageDigest.getInstance("SHA-256");
    try (TsFileSequenceReader sequenceReader =
            new TsFileSequenceReader(target.getAbsolutePath(), config);
        TsFileReader reader = new TsFileReader(sequenceReader)) {
      QueryDataSet dataSet =
          reader.query(
              QueryExpression.create(
                  Collections.singletonList(new Path(DEVICE, "value", true)), null));
      int rows = 0;
      while (dataSet.hasNext()) {
        org.apache.tsfile.read.common.RowRecord row = dataSet.next();
        assertEquals(rows, row.getTimestamp());
        assertEquals(rows * 3, row.getFields().get(0).getIntV());
        digest.update(ByteBuffer.allocate(Long.BYTES).putLong(row.getTimestamp()).array());
        digest.update(
            ByteBuffer.allocate(Integer.BYTES).putInt(row.getFields().get(0).getIntV()).array());
        rows++;
      }
      return new VerificationResult(rows, hex(digest.digest()));
    }
  }

  private static java.nio.file.Path configuredOutput() throws Exception {
    String configured = System.getProperty(OUTPUT_PROPERTY, "").trim();
    if (configured.isEmpty()) {
      return null;
    }
    java.nio.file.Path output = java.nio.file.Path.of(configured).toAbsolutePath();
    java.nio.file.Path parent = output.getParent();
    if (parent != null) {
      Files.createDirectories(parent);
    }
    return output;
  }

  private static void writeStructuredResults(
      java.nio.file.Path output, List<FailpointResult> results) throws Exception {
    StringBuilder csv = new StringBuilder();
    for (FailpointResult result : results) {
      result.assertCompleteAndVerified();
      String row = result.toCsv();
      assertEquals(11, row.split(",", -1).length);
      csv.append(row).append('\n');
      System.out.println(row);
    }
    assertEquals(EXPECTED_FAILPOINT_COUNT, csv.toString().lines().count());
    if (output != null) {
      Files.writeString(output, csv, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
      assertEquals(EXPECTED_FAILPOINT_COUNT, Files.readAllLines(output).size());
    }
  }

  private static String hex(byte[] value) {
    StringBuilder result = new StringBuilder(value.length * 2);
    for (byte item : value) {
      result.append(String.format(Locale.ROOT, "%02x", Byte.toUnsignedInt(item)));
    }
    return result.toString();
  }

  private static AuthenticatedTsFileConfig originalConfig() {
    return AuthenticatedTsFileConfig.builder(ORIGINAL_KEY)
        .externalGeneration(7)
        .fileEpoch(11)
        .build();
  }

  private static AuthenticatedTsFileConfig replacementConfig() {
    return AuthenticatedTsFileConfig.builder(REPLACEMENT_KEY)
        .externalGeneration(7)
        .fileEpoch(11)
        .build();
  }

  private static final class VerificationResult {
    private final int rows;
    private final String digest;

    private VerificationResult(int rows, String digest) {
      this.rows = rows;
      this.digest = digest;
    }
  }

  private static final class FailpointResult {
    private final String failpoint;
    private final int expectedChildExit;
    private final int actualChildExit;
    private final int reopenedGeneration;
    private final int keyEpoch;
    private final int fileVersion;
    private final String rowDigest;
    private final long nonceCount;
    private final long nonceDuplicateCount;
    private final boolean nonceUnique;
    private final boolean resultVerified;

    private FailpointResult(
        String failpoint,
        int expectedChildExit,
        int actualChildExit,
        int reopenedGeneration,
        int keyEpoch,
        int fileVersion,
        String rowDigest,
        long nonceCount,
        long nonceDuplicateCount,
        boolean nonceUnique,
        boolean resultVerified) {
      this.failpoint = failpoint;
      this.expectedChildExit = expectedChildExit;
      this.actualChildExit = actualChildExit;
      this.reopenedGeneration = reopenedGeneration;
      this.keyEpoch = keyEpoch;
      this.fileVersion = fileVersion;
      this.rowDigest = rowDigest;
      this.nonceCount = nonceCount;
      this.nonceDuplicateCount = nonceDuplicateCount;
      this.nonceUnique = nonceUnique;
      this.resultVerified = resultVerified;
    }

    private void assertCompleteAndVerified() {
      assertTrue(failpoint != null && !failpoint.isEmpty());
      assertTrue(expectedChildExit > 0);
      assertEquals(expectedChildExit, actualChildExit);
      assertTrue(reopenedGeneration > 0);
      assertTrue(keyEpoch > 0);
      assertEquals(TSFileConfig.VERSION_NUMBER_V5, fileVersion);
      assertTrue(rowDigest != null && rowDigest.matches("[0-9a-f]{64}"));
      assertTrue(nonceCount > 0);
      assertEquals(0, nonceDuplicateCount);
      assertTrue(nonceUnique);
      assertTrue(resultVerified);
    }

    private String toCsv() {
      return String.format(
          Locale.ROOT,
          "%s,%d,%d,%d,%d,%d,%s,%d,%d,%s,%s",
          failpoint,
          expectedChildExit,
          actualChildExit,
          reopenedGeneration,
          keyEpoch,
          fileVersion,
          rowDigest,
          nonceCount,
          nonceDuplicateCount,
          nonceUnique,
          resultVerified);
    }
  }
}
