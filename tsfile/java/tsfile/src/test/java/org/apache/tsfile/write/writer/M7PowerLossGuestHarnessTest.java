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
import org.apache.tsfile.read.AuthenticatedQueryExecutionReport;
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
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

/** Guest-only deterministic workload and post-reboot recovery checker for approved power tests. */
public class M7PowerLossGuestHarnessTest {

  private static final String ENABLED_PROPERTY = "confidential.powerloss.harness.enabled";
  private static final String ACTION_PROPERTY = "confidential.powerloss.harness.action";
  private static final String CASE_DIRECTORY_PROPERTY = "confidential.powerloss.harness.caseDir";
  private static final String BOUNDARY_PROPERTY = "confidential.powerloss.harness.boundary";
  private static final String CASE_ID_PROPERTY = "confidential.powerloss.harness.caseId";
  private static final String SOURCE_IDENTITY_PROPERTY =
      "confidential.powerloss.harness.sourceIdentity";
  private static final String ENVIRONMENT_BEFORE_SHA_PROPERTY =
      "confidential.powerloss.harness.environmentBeforeSha256";
  private static final String ENVIRONMENT_AFTER_SHA_PROPERTY =
      "confidential.powerloss.harness.environmentAfterSha256";
  private static final String ALLOW_COMPLETION_PROPERTY =
      "confidential.powerloss.harness.allowCompletion";

  private static final String PLAN_SCHEMA = "ccdb-m7-powerloss-plan-v1";
  private static final String RESULT_SCHEMA = "CCDB-M7-POWERLOSS-RESULT-1";
  private static final int BASELINE_ROWS = 64;
  private static final int APPENDED_ROWS = 96;
  private static final byte[] ORIGINAL_KEY =
      "powerloss-guest-original-key".getBytes(StandardCharsets.UTF_8);
  private static final byte[] REPLACEMENT_KEY =
      "powerloss-guest-replacement-key".getBytes(StandardCharsets.UTF_8);
  private static final IDeviceID DEVICE =
      IDeviceID.Factory.DEFAULT_FACTORY.create("root.secure.powerloss");

  @Test
  public void testConfiguredGuestAction() throws Exception {
    assertTrue(Boolean.getBoolean(ENABLED_PROPERTY));
    java.nio.file.Path caseDirectory = requiredCaseDirectory();
    String action = requiredProperty(ACTION_PROPERTY);
    if ("workload".equals(action)) {
      runWorkload(caseDirectory);
    } else if ("inspect".equals(action)) {
      runRecoveryInspection(caseDirectory);
    } else {
      throw new IllegalArgumentException("unsupported guest harness action");
    }
  }

  @Test
  public void testLocalExternalWaitAndRecoveryContract() throws Exception {
    java.nio.file.Path directory = Files.createTempDirectory("ccdb-powerloss-contract-");
    java.nio.file.Path marker = directory.resolve("boundary-reached.json");
    java.nio.file.Path continueMarker = directory.resolve("test-only-continue.marker");
    java.nio.file.Path stateLog = directory.resolve("guest-workload-state.log");
    String sourceIdentity = "a".repeat(64);
    String environmentBefore = "b".repeat(64);
    String environmentAfter = "c".repeat(64);
    Thread release =
        new Thread(
            () -> {
              try {
                long deadline = System.nanoTime() + 30_000_000_000L;
                while (!Files.isRegularFile(marker) && System.nanoTime() < deadline) {
                  Thread.sleep(20L);
                }
                if (!Files.isRegularFile(marker)) {
                  return;
                }
                Files.writeString(
                    continueMarker,
                    "LOCAL CONTRACT RELEASE ONLY\n",
                    StandardOpenOption.CREATE_NEW,
                    StandardOpenOption.WRITE);
              } catch (Exception ignored) {
                // The assertions in the main test thread report a failed release deterministically.
              }
            },
            "ccdb-powerloss-local-release");
    try {
      setProperty(ENABLED_PROPERTY, "true");
      setProperty(ACTION_PROPERTY, "workload");
      setProperty(CASE_DIRECTORY_PROPERTY, directory.toString());
      setProperty(BOUNDARY_PROPERTY, "AFTER_ATOMIC_REPLACEMENT");
      setProperty(CASE_ID_PROPERTY, "pl-after-atomic-replacement");
      setProperty(SOURCE_IDENTITY_PROPERTY, sourceIdentity);
      setProperty(ENVIRONMENT_BEFORE_SHA_PROPERTY, environmentBefore);
      setProperty(ALLOW_COMPLETION_PROPERTY, "true");
      armWaitFailpoint(
          marker,
          continueMarker,
          stateLog,
          "AFTER_ATOMIC_REPLACEMENT",
          "pl-after-atomic-replacement",
          sourceIdentity);
      release.start();
      runWorkload(directory);
      release.join(30_000L);
      assertFalse(release.isAlive());
      assertTrue(Files.readString(marker).contains("AFTER_ATOMIC_REPLACEMENT"));
      assertTrue(Files.readString(stateLog).contains("logs_flushed=true"));

      clearFailpointProperties();
      setProperty(ACTION_PROPERTY, "inspect");
      setProperty(ENVIRONMENT_AFTER_SHA_PROPERTY, environmentAfter);
      runRecoveryInspection(directory);
      List<String> recovery = Files.readAllLines(directory.resolve("recovery.csv"));
      assertEquals(2, recovery.size());
      assertTrue(recovery.get(1).endsWith("\"PASS\",\"NONE\""));
    } finally {
      clearHarnessProperties();
      clearFailpointProperties();
      if (release.isAlive()) {
        release.interrupt();
        release.join(5_000L);
      }
      try (java.util.stream.Stream<java.nio.file.Path> paths = Files.walk(directory)) {
        for (java.nio.file.Path path : paths.sorted(Comparator.reverseOrder()).toList()) {
          Files.deleteIfExists(path);
        }
      }
    }
  }

  private static void runWorkload(java.nio.file.Path caseDirectory) throws Exception {
    String boundary = requiredProperty(BOUNDARY_PROPERTY);
    AuthenticatedLifecycleTestFailpoint.Point point =
        AuthenticatedLifecycleTestFailpoint.Point.valueOf(boundary);
    String caseId = requiredProperty(CASE_ID_PROPERTY);
    assertEquals(caseId(point), caseId);
    String sourceIdentity = requiredSha256(SOURCE_IDENTITY_PROPERTY);
    String environmentBefore = requiredSha256(ENVIRONMENT_BEFORE_SHA_PROPERTY);
    File target = caseDirectory.resolve("target.tsfile").toFile();
    assertFalse(target.exists());
    writeRange(target, originalConfig(), 0, BASELINE_ROWS);
    AuthenticatedTsFileInspector.Report baseline =
        AuthenticatedTsFileInspector.inspect(target, originalConfig());
    assertTrue(baseline.isCompleteAndVerified());
    assertEquals(1, baseline.getManifestGeneration());

    boolean replacementPublished =
        point == AuthenticatedLifecycleTestFailpoint.Point.AFTER_ATOMIC_REPLACEMENT;
    boolean rewrap = isRewrapBoundary(point);
    int expectedGeneration = replacementPublished ? 2 : 1;
    int expectedRows = replacementPublished && !rewrap ? APPENDED_ROWS : BASELINE_ROWS;
    LinkedHashMap<String, String> plan = new LinkedHashMap<>();
    plan.put("schema", PLAN_SCHEMA);
    plan.put("case_id", caseId);
    plan.put("force_boundary", boundary);
    plan.put("source_identity", sourceIdentity);
    plan.put("operation", rewrap ? "rewrap" : "append");
    plan.put("target_file", "target.tsfile");
    plan.put("environment_before_sha256", environmentBefore);
    plan.put("last_expected_committed_generation", Integer.toString(expectedGeneration));
    plan.put("expected_row_count", Integer.toString(expectedRows));
    plan.put("expected_result_digest", expectedDigest(expectedRows));
    plan.put("uncommitted_row_start", Integer.toString(BASELINE_ROWS));
    plan.put("uncommitted_row_end", Integer.toString(APPENDED_ROWS));
    forceNewFile(caseDirectory.resolve("case-plan.properties"), properties(plan));

    if (rewrap) {
      AuthenticatedTsFileKeyRewrapper.rewrap(target, originalConfig(), replacementConfig());
    } else {
      ForceAppendTsFileWriter appendWriter = new ForceAppendTsFileWriter(target, originalConfig());
      appendWriter.doTruncate();
      try (TsFileWriter writer = new TsFileWriter(appendWriter)) {
        register(writer);
        for (int position = BASELINE_ROWS; position < APPENDED_ROWS; position++) {
          write(writer, position);
        }
      }
    }
    assertTrue(Boolean.getBoolean(ALLOW_COMPLETION_PROPERTY));
  }

  private static void runRecoveryInspection(java.nio.file.Path caseDirectory) throws Exception {
    Map<String, String> plan = readProperties(caseDirectory.resolve("case-plan.properties"));
    assertEquals(PLAN_SCHEMA, plan.get("schema"));
    assertEquals(requiredProperty(SOURCE_IDENTITY_PROPERTY), plan.get("source_identity"));
    String environmentAfter = requiredSha256(ENVIRONMENT_AFTER_SHA_PROPERTY);
    int expectedGeneration = Integer.parseInt(plan.get("last_expected_committed_generation"));
    int expectedRows = Integer.parseInt(plan.get("expected_row_count"));
    String expectedDigest = plan.get("expected_result_digest");
    AuthenticatedLifecycleTestFailpoint.Point point =
        AuthenticatedLifecycleTestFailpoint.Point.valueOf(plan.get("force_boundary"));
    AuthenticatedTsFileConfig config =
        point == AuthenticatedLifecycleTestFailpoint.Point.AFTER_ATOMIC_REPLACEMENT
                && isRewrapBoundary(point)
            ? replacementConfig()
            : originalConfig();
    File target = caseDirectory.resolve(plan.get("target_file")).toFile();
    AuthenticatedTsFileInspector.Report report =
        AuthenticatedTsFileInspector.inspect(target, config);
    VerificationResult verification = readAndDigestRows(target, config, expectedRows);
    AuthenticatedNonceAudit audit = report.getNonceAudit();
    assertTrue(report.isCompleteAndVerified());
    assertEquals(TSFileConfig.VERSION_NUMBER_V5, report.getFileVersion());
    assertEquals(expectedGeneration, report.getManifestGeneration());
    assertEquals(expectedRows, verification.rows);
    assertEquals(expectedDigest, verification.digest);
    assertFalse(verification.legacyDowngradeAttempted);
    assertEquals(0, audit.getDuplicateCount());
    assertTrue(audit.isUnique());

    forceNewFile(caseDirectory.resolve("inspector.json"), report.toJson() + "\n");
    List<String> fields =
        List.of(
            RESULT_SCHEMA,
            plan.get("case_id"),
            plan.get("force_boundary"),
            plan.get("source_identity"),
            sha256(target.toPath()),
            plan.get("environment_before_sha256"),
            environmentAfter,
            plan.get("last_expected_committed_generation"),
            Integer.toString(report.getManifestGeneration()),
            Integer.toString(report.getDataKeyEpoch()),
            Integer.toString(Byte.toUnsignedInt(report.getFileVersion())),
            plan.get("expected_row_count"),
            Integer.toString(verification.rows),
            expectedDigest,
            verification.digest,
            Long.toString(audit.getTotalUseCount()),
            Long.toString(audit.getDuplicateCount()),
            Boolean.toString(audit.isUnique()),
            Boolean.toString(verification.legacyDowngradeAttempted),
            "false",
            "COMPLETE_AND_VERIFIED",
            "PASS",
            "NONE");
    String header =
        "schema_version,case_id,force_boundary,source_identity,file_sha256,"
            + "environment_before_sha256,environment_after_sha256,"
            + "last_expected_committed_generation,reopened_generation,key_epoch,file_version,"
            + "expected_row_count,actual_row_count,expected_result_digest,actual_result_digest,"
            + "nonce_use_count,nonce_duplicate_count,nonce_unique,uncommitted_rows_visible,"
            + "legacy_downgrade_attempted,inspector_status,final_result,error_category\n";
    forceNewFile(caseDirectory.resolve("recovery.csv"), header + csvRow(fields) + "\n");
  }

  private static boolean isRewrapBoundary(AuthenticatedLifecycleTestFailpoint.Point point) {
    return point == AuthenticatedLifecycleTestFailpoint.Point.BEFORE_CRYPTO_HEADER_FORCE
        || point == AuthenticatedLifecycleTestFailpoint.Point.AFTER_CRYPTO_HEADER_FORCE;
  }

  private static String caseId(AuthenticatedLifecycleTestFailpoint.Point point) {
    return "pl-" + point.name().toLowerCase(Locale.ROOT).replace('_', '-');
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

  private static VerificationResult readAndDigestRows(
      File target, AuthenticatedTsFileConfig config, int expectedRows) throws Exception {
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
        assertTrue(rows < expectedRows);
        assertEquals(rows, row.getTimestamp());
        assertEquals(rows * 3, row.getFields().get(0).getIntV());
        updateDigest(digest, row.getTimestamp(), row.getFields().get(0).getIntV());
        rows++;
      }
      AuthenticatedQueryExecutionReport executionReport = reader.getLastQueryExecutionReport();
      boolean legacyDowngradeAttempted =
          executionReport.getMode() == AuthenticatedQueryExecutionReport.Mode.FEATURE_OFF_V4;
      assertTrue(executionReport.getMode().name().startsWith("AUTHENTICATED_"));
      return new VerificationResult(rows, hex(digest.digest()), legacyDowngradeAttempted);
    }
  }

  private static String expectedDigest(int rows) throws Exception {
    MessageDigest digest = MessageDigest.getInstance("SHA-256");
    for (int position = 0; position < rows; position++) {
      updateDigest(digest, position, position * 3);
    }
    return hex(digest.digest());
  }

  private static void updateDigest(MessageDigest digest, long timestamp, int value) {
    digest.update(ByteBuffer.allocate(Long.BYTES).putLong(timestamp).array());
    digest.update(ByteBuffer.allocate(Integer.BYTES).putInt(value).array());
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

  private static java.nio.file.Path requiredCaseDirectory() {
    java.nio.file.Path path =
        java.nio.file.Path.of(requiredProperty(CASE_DIRECTORY_PROPERTY))
            .toAbsolutePath()
            .normalize();
    assertTrue(Files.isDirectory(path));
    return path;
  }

  private static String requiredProperty(String property) {
    String value = System.getProperty(property, "").trim();
    assertFalse(value.isEmpty());
    return value;
  }

  private static String requiredSha256(String property) {
    String value = requiredProperty(property);
    assertTrue(value.matches("[0-9a-f]{64}"));
    return value;
  }

  private static void armWaitFailpoint(
      java.nio.file.Path marker,
      java.nio.file.Path continueMarker,
      java.nio.file.Path stateLog,
      String boundary,
      String caseId,
      String sourceIdentity) {
    setProperty(AuthenticatedLifecycleTestFailpoint.ENABLED_PROPERTY, "true");
    setProperty(AuthenticatedLifecycleTestFailpoint.POINT_PROPERTY, boundary);
    setProperty(
        AuthenticatedLifecycleTestFailpoint.MODE_PROPERTY,
        AuthenticatedLifecycleTestFailpoint.WAIT_EXTERNAL_MODE);
    setProperty(AuthenticatedLifecycleTestFailpoint.REACHED_MARKER_PROPERTY, marker.toString());
    setProperty(
        AuthenticatedLifecycleTestFailpoint.CONTINUE_MARKER_PROPERTY, continueMarker.toString());
    setProperty(AuthenticatedLifecycleTestFailpoint.STATE_LOG_PROPERTY, stateLog.toString());
    setProperty(AuthenticatedLifecycleTestFailpoint.CASE_ID_PROPERTY, caseId);
    setProperty(AuthenticatedLifecycleTestFailpoint.SOURCE_IDENTITY_PROPERTY, sourceIdentity);
  }

  private static void setProperty(String property, String value) {
    System.setProperty(property, value);
  }

  private static void clearHarnessProperties() {
    for (String property :
        List.of(
            ENABLED_PROPERTY,
            ACTION_PROPERTY,
            CASE_DIRECTORY_PROPERTY,
            BOUNDARY_PROPERTY,
            CASE_ID_PROPERTY,
            SOURCE_IDENTITY_PROPERTY,
            ENVIRONMENT_BEFORE_SHA_PROPERTY,
            ENVIRONMENT_AFTER_SHA_PROPERTY,
            ALLOW_COMPLETION_PROPERTY)) {
      System.clearProperty(property);
    }
  }

  private static void clearFailpointProperties() {
    for (String property :
        List.of(
            AuthenticatedLifecycleTestFailpoint.ENABLED_PROPERTY,
            AuthenticatedLifecycleTestFailpoint.POINT_PROPERTY,
            AuthenticatedLifecycleTestFailpoint.MODE_PROPERTY,
            AuthenticatedLifecycleTestFailpoint.REACHED_MARKER_PROPERTY,
            AuthenticatedLifecycleTestFailpoint.CONTINUE_MARKER_PROPERTY,
            AuthenticatedLifecycleTestFailpoint.STATE_LOG_PROPERTY,
            AuthenticatedLifecycleTestFailpoint.CASE_ID_PROPERTY,
            AuthenticatedLifecycleTestFailpoint.SOURCE_IDENTITY_PROPERTY)) {
      System.clearProperty(property);
    }
  }

  private static String properties(LinkedHashMap<String, String> values) {
    StringBuilder output = new StringBuilder();
    values.forEach(
        (key, value) -> {
          if (value.indexOf('\n') >= 0 || value.indexOf('\r') >= 0) {
            throw new IllegalArgumentException();
          }
          output.append(key).append('=').append(value).append('\n');
        });
    return output.toString();
  }

  private static Map<String, String> readProperties(java.nio.file.Path path) throws IOException {
    Map<String, String> result = new LinkedHashMap<>();
    for (String line : Files.readAllLines(path, StandardCharsets.UTF_8)) {
      int separator = line.indexOf('=');
      if (separator <= 0
          || result.put(line.substring(0, separator), line.substring(separator + 1)) != null) {
        throw new IllegalArgumentException();
      }
    }
    return result;
  }

  private static String csvRow(List<String> values) {
    List<String> encoded = new ArrayList<>(values.size());
    for (String value : values) {
      encoded.add("\"" + value.replace("\"", "\"\"") + "\"");
    }
    return String.join(",", encoded);
  }

  private static void forceNewFile(java.nio.file.Path path, String content) throws IOException {
    byte[] bytes = content.getBytes(StandardCharsets.UTF_8);
    try (FileChannel channel =
        FileChannel.open(path, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)) {
      ByteBuffer buffer = ByteBuffer.wrap(bytes);
      while (buffer.hasRemaining()) {
        channel.write(buffer);
      }
      channel.force(true);
    }
  }

  private static String sha256(java.nio.file.Path path) throws Exception {
    MessageDigest digest = MessageDigest.getInstance("SHA-256");
    try (java.io.InputStream input = Files.newInputStream(path)) {
      byte[] buffer = new byte[1024 * 1024];
      int read;
      while ((read = input.read(buffer)) >= 0) {
        if (read > 0) {
          digest.update(buffer, 0, read);
        }
      }
    }
    return hex(digest.digest());
  }

  private static String hex(byte[] value) {
    StringBuilder result = new StringBuilder(value.length * 2);
    for (byte item : value) {
      result.append(String.format(Locale.ROOT, "%02x", Byte.toUnsignedInt(item)));
    }
    return result.toString();
  }

  private static final class VerificationResult {
    private final int rows;
    private final String digest;
    private final boolean legacyDowngradeAttempted;

    private VerificationResult(int rows, String digest, boolean legacyDowngradeAttempted) {
      this.rows = rows;
      this.digest = digest;
      this.legacyDowngradeAttempted = legacyDowngradeAttempted;
    }
  }
}
