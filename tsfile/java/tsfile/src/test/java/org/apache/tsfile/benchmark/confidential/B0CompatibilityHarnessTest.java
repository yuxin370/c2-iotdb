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

package org.apache.tsfile.benchmark.confidential;

import org.apache.tsfile.common.conf.TSFileConfig;
import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.file.metadata.IDeviceID;
import org.apache.tsfile.file.metadata.enums.CompressionType;
import org.apache.tsfile.file.metadata.enums.TSEncoding;
import org.apache.tsfile.read.TsFileReader;
import org.apache.tsfile.read.TsFileSequenceReader;
import org.apache.tsfile.read.common.Path;
import org.apache.tsfile.read.common.RowRecord;
import org.apache.tsfile.read.expression.QueryExpression;
import org.apache.tsfile.read.query.dataset.QueryDataSet;
import org.apache.tsfile.write.TsFileWriter;
import org.apache.tsfile.write.record.TSRecord;
import org.apache.tsfile.write.record.datapoint.IntDataPoint;
import org.apache.tsfile.write.schema.MeasurementSchema;

import org.junit.Assume;
import org.junit.Test;

import java.io.File;
import java.lang.reflect.InvocationTargetException;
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
import static org.junit.Assert.fail;

/** Offline compatibility harness copied verbatim into the detached frozen-B0 worktree. */
public class B0CompatibilityHarnessTest {

  private static final IDeviceID DEVICE =
      IDeviceID.Factory.DEFAULT_FACTORY.create("root.confidential.compatibility");
  private static final String MEASUREMENT = "value";
  private static final int ROW_COUNT = 128;
  private static final byte[] CORRECT_KEY =
      "b0-compatibility-authenticated-key".getBytes(StandardCharsets.UTF_8);
  private static final byte[] WRONG_KEY =
      "b0-compatibility-wrong-master-key".getBytes(StandardCharsets.UTF_8);

  @Test
  public void runConfiguredCompatibilityCase() throws Exception {
    Assume.assumeTrue(Boolean.getBoolean("confidential.b0.compatibility.enabled"));
    String action = property("confidential.b0.action");
    String caseId = property("confidential.b0.caseId");
    File fixture = new File(property("confidential.b0.fixture")).getAbsoluteFile();
    File output = new File(property("confidential.b0.output")).getAbsoluteFile();
    String writerIdentity = property("confidential.b0.writerIdentity");
    String readerIdentity = property("confidential.b0.readerIdentity");

    switch (action) {
      case "write_v4":
        writeV4(fixture);
        recordSuccess(caseId, fixture, output, writerIdentity, readerIdentity, readLegacy(fixture));
        break;
      case "read_v4":
        recordSuccess(caseId, fixture, output, writerIdentity, readerIdentity, readLegacy(fixture));
        break;
      case "write_v5":
        writeV5(fixture);
        recordSuccess(
            caseId,
            fixture,
            output,
            writerIdentity,
            readerIdentity,
            readSecure(fixture, CORRECT_KEY));
        break;
      case "reject":
        expectRejection(
            caseId,
            fixture,
            output,
            writerIdentity,
            readerIdentity,
            property("confidential.b0.readerMode"),
            property("confidential.b0.expectedFailure"));
        break;
      case "mutate_reject":
        mutateFixture(
            new File(property("confidential.b0.source")).getAbsoluteFile(),
            fixture,
            property("confidential.b0.mutation"));
        expectRejection(
            caseId,
            fixture,
            output,
            writerIdentity,
            readerIdentity,
            "secure",
            property("confidential.b0.expectedFailure"));
        break;
      default:
        throw new IllegalArgumentException("unknown compatibility action: " + action);
    }
  }

  private static void writeV4(File fixture) throws Exception {
    prepareFixture(fixture);
    try (TsFileWriter writer = new TsFileWriter(fixture)) {
      register(writer);
      writeRows(writer);
    }
    assertEquals(4, fileVersion(fixture));
  }

  private static void writeV5(File fixture) throws Exception {
    prepareFixture(fixture);
    Object config = secureConfig(CORRECT_KEY);
    try {
      Class<?> configClass = config.getClass();
      try (TsFileWriter writer =
          (TsFileWriter)
              TsFileWriter.class
                  .getConstructor(File.class, configClass)
                  .newInstance(fixture, config)) {
        register(writer);
        writeRows(writer);
      }
    } finally {
      closeConfig(config);
    }
    assertEquals(5, fileVersion(fixture));
  }

  private static void register(TsFileWriter writer) throws Exception {
    writer.registerTimeseries(
        new Path(DEVICE),
        new MeasurementSchema(
            MEASUREMENT, TSDataType.INT32, TSEncoding.TS_2DIFF, CompressionType.SNAPPY));
  }

  private static void writeRows(TsFileWriter writer) throws Exception {
    for (int position = 0; position < ROW_COUNT; position++) {
      TSRecord record = new TSRecord(DEVICE, position);
      record.addTuple(new IntDataPoint(MEASUREMENT, position * 3));
      writer.writeRecord(record);
    }
  }

  private static Result readLegacy(File fixture) throws Exception {
    try (TsFileSequenceReader sequenceReader = new TsFileSequenceReader(fixture.getAbsolutePath());
        TsFileReader reader = new TsFileReader(sequenceReader)) {
      return consume(reader);
    }
  }

  private static Result readSecure(File fixture, byte[] key) throws Exception {
    Object config = secureConfig(key);
    try {
      TsFileSequenceReader sequenceReader =
          (TsFileSequenceReader)
              TsFileSequenceReader.class
                  .getConstructor(String.class, config.getClass())
                  .newInstance(fixture.getAbsolutePath(), config);
      try (TsFileSequenceReader closeableSequenceReader = sequenceReader;
          TsFileReader reader = new TsFileReader(sequenceReader)) {
        return consume(reader);
      }
    } finally {
      closeConfig(config);
    }
  }

  private static Result consume(TsFileReader reader) throws Exception {
    QueryDataSet dataSet =
        reader.query(
            QueryExpression.create(
                Collections.singletonList(new Path(DEVICE, MEASUREMENT, true)), null));
    MessageDigest digest = MessageDigest.getInstance("SHA-256");
    int rows = 0;
    while (dataSet.hasNext()) {
      RowRecord row = dataSet.next();
      int value = row.getFields().get(0).getIntV();
      assertEquals(rows, row.getTimestamp());
      assertEquals(rows * 3, value);
      digest.update(ByteBuffer.allocate(Long.BYTES).putLong(row.getTimestamp()).array());
      digest.update(ByteBuffer.allocate(Integer.BYTES).putInt(value).array());
      rows++;
    }
    assertEquals(ROW_COUNT, rows);
    return new Result(rows, hex(digest.digest()));
  }

  private static void expectRejection(
      String caseId,
      File fixture,
      File output,
      String writerIdentity,
      String readerIdentity,
      String readerMode,
      String expectedFailure)
      throws Exception {
    String actualFailure;
    try {
      if ("legacy".equals(readerMode) || "missing".equals(readerMode)) {
        readLegacy(fixture);
      } else if ("wrong".equals(readerMode)) {
        readSecure(fixture, WRONG_KEY);
      } else if ("secure".equals(readerMode)) {
        readSecure(fixture, CORRECT_KEY);
      } else {
        throw new IllegalArgumentException("unknown reader mode: " + readerMode);
      }
      actualFailure = "ACCEPTED";
    } catch (Throwable failure) {
      actualFailure = classify(failure);
    }
    boolean passed = expectedFailure.equals(actualFailure);
    appendRow(
        output,
        new Row(
            caseId,
            fixture.getName(),
            writerIdentity,
            readerIdentity,
            "REJECT:" + expectedFailure,
            "REJECT:" + actualFailure,
            actualFailure,
            fileVersion(fixture),
            0,
            "",
            sha256(fixture),
            passed ? "PASS" : "FAIL"));
    if (!passed) {
      fail("expected " + expectedFailure + " but observed " + actualFailure);
    }
  }

  private static void recordSuccess(
      String caseId,
      File fixture,
      File output,
      String writerIdentity,
      String readerIdentity,
      Result result)
      throws Exception {
    appendRow(
        output,
        new Row(
            caseId,
            fixture.getName(),
            writerIdentity,
            readerIdentity,
            "SUCCESS",
            "SUCCESS",
            "NONE",
            fileVersion(fixture),
            result.rows,
            result.digest,
            sha256(fixture),
            "PASS"));
  }

  private static void mutateFixture(File source, File target, String mutation) throws Exception {
    prepareFixture(target);
    byte[] bytes = Files.readAllBytes(source.toPath());
    int header = find(bytes, "CSH1");
    assertTrue(header >= 0);
    switch (mutation) {
      case "unknown_secure_version":
        bytes[header + 8] = 0;
        bytes[header + 9] = 2;
        break;
      case "AGCM":
      case "PGCM":
        byte[] magic = mutation.getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(magic, 0, bytes, header, magic.length);
        break;
      default:
        throw new IllegalArgumentException("unknown fixture mutation: " + mutation);
    }
    Files.write(target.toPath(), bytes);
  }

  @SuppressWarnings({"rawtypes", "unchecked"})
  private static Object secureConfig(byte[] key) throws Exception {
    Class<?> configClass =
        Class.forName("org.apache.tsfile.encrypt.segment.AuthenticatedTsFileConfig");
    Object builder = configClass.getMethod("builder", byte[].class).invoke(null, (Object) key);
    builder = builder.getClass().getMethod("externalGeneration", long.class).invoke(builder, 7L);
    builder = builder.getClass().getMethod("fileEpoch", long.class).invoke(builder, 11L);
    return builder.getClass().getMethod("build").invoke(builder);
  }

  private static void closeConfig(Object config) throws Exception {
    if (config instanceof AutoCloseable) {
      ((AutoCloseable) config).close();
    }
  }

  private static String classify(Throwable failure) {
    Throwable cursor = unwrap(failure);
    while (cursor != null) {
      if (cursor.getClass().getName().endsWith("SecureFormatException")) {
        try {
          return cursor.getClass().getMethod("getError").invoke(cursor).toString();
        } catch (ReflectiveOperationException ignored) {
          return "SECURE_FORMAT_ERROR";
        }
      }
      if (cursor.getClass().getName().endsWith("FileVersionTooOldException")) {
        return "UNSUPPORTED_FILE_VERSION";
      }
      cursor = cursor.getCause();
    }
    return unwrap(failure).getClass().getSimpleName().toUpperCase(Locale.ROOT);
  }

  private static Throwable unwrap(Throwable failure) {
    Throwable result = failure;
    while (result instanceof InvocationTargetException
        && ((InvocationTargetException) result).getTargetException() != null) {
      result = ((InvocationTargetException) result).getTargetException();
    }
    return result;
  }

  private static void prepareFixture(File fixture) throws Exception {
    File parent = fixture.getParentFile();
    if (parent != null) {
      Files.createDirectories(parent.toPath());
    }
    Files.deleteIfExists(fixture.toPath());
  }

  private static int fileVersion(File fixture) throws Exception {
    byte[] prefix = Files.readAllBytes(fixture.toPath());
    int offset = TSFileConfig.MAGIC_STRING.getBytes(TSFileConfig.STRING_CHARSET).length;
    assertTrue(prefix.length > offset);
    return Byte.toUnsignedInt(prefix[offset]);
  }

  private static int find(byte[] source, String value) {
    byte[] target = value.getBytes(StandardCharsets.US_ASCII);
    for (int offset = 0; offset <= source.length - target.length; offset++) {
      boolean match = true;
      for (int index = 0; index < target.length; index++) {
        match &= source[offset + index] == target[index];
      }
      if (match) {
        return offset;
      }
    }
    return -1;
  }

  private static String sha256(File file) throws Exception {
    MessageDigest digest = MessageDigest.getInstance("SHA-256");
    digest.update(Files.readAllBytes(file.toPath()));
    return hex(digest.digest());
  }

  private static String hex(byte[] value) {
    StringBuilder output = new StringBuilder(value.length * 2);
    for (byte item : value) {
      output.append(String.format(Locale.ROOT, "%02x", Byte.toUnsignedInt(item)));
    }
    return output.toString();
  }

  private static void appendRow(File output, Row row) throws Exception {
    File parent = output.getParentFile();
    if (parent != null) {
      Files.createDirectories(parent.toPath());
    }
    boolean header = !output.isFile() || output.length() == 0;
    StringBuilder csv = new StringBuilder();
    if (header) {
      csv.append(
          "case_id,fixture,writer_identity,reader_identity,expected_outcome,actual_outcome,"
              + "failure_classification,file_version,rows,result_digest,fixture_sha256,status\n");
    }
    List<String> values = new ArrayList<>();
    Collections.addAll(
        values,
        row.caseId,
        row.fixture,
        row.writerIdentity,
        row.readerIdentity,
        row.expectedOutcome,
        row.actualOutcome,
        row.failureClassification,
        Integer.toString(row.fileVersion),
        Integer.toString(row.rows),
        row.resultDigest,
        row.fixtureSha256,
        row.status);
    for (int index = 0; index < values.size(); index++) {
      if (index > 0) {
        csv.append(',');
      }
      csv.append(csvValue(values.get(index)));
    }
    csv.append('\n');
    Files.writeString(output.toPath(), csv, StandardOpenOption.CREATE, StandardOpenOption.APPEND);
  }

  private static String csvValue(String value) {
    return '"' + value.replace("\"", "\"\"") + '"';
  }

  private static String property(String name) {
    String value = System.getProperty(name, "").trim();
    if (value.isEmpty()) {
      throw new IllegalArgumentException("missing system property: " + name);
    }
    return value;
  }

  private static final class Result {
    private final int rows;
    private final String digest;

    private Result(int rows, String digest) {
      this.rows = rows;
      this.digest = digest;
    }
  }

  private static final class Row {
    private final String caseId;
    private final String fixture;
    private final String writerIdentity;
    private final String readerIdentity;
    private final String expectedOutcome;
    private final String actualOutcome;
    private final String failureClassification;
    private final int fileVersion;
    private final int rows;
    private final String resultDigest;
    private final String fixtureSha256;
    private final String status;

    private Row(
        String caseId,
        String fixture,
        String writerIdentity,
        String readerIdentity,
        String expectedOutcome,
        String actualOutcome,
        String failureClassification,
        int fileVersion,
        int rows,
        String resultDigest,
        String fixtureSha256,
        String status) {
      this.caseId = caseId;
      this.fixture = fixture;
      this.writerIdentity = writerIdentity;
      this.readerIdentity = readerIdentity;
      this.expectedOutcome = expectedOutcome;
      this.actualOutcome = actualOutcome;
      this.failureClassification = failureClassification;
      this.fileVersion = fileVersion;
      this.rows = rows;
      this.resultDigest = resultDigest;
      this.fixtureSha256 = fixtureSha256;
      this.status = status;
    }
  }
}
