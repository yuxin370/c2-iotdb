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
import org.apache.tsfile.common.conf.TSFileDescriptor;
import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.file.metadata.IDeviceID;
import org.apache.tsfile.file.metadata.enums.CompressionType;
import org.apache.tsfile.file.metadata.enums.TSEncoding;
import org.apache.tsfile.read.TsFileReader;
import org.apache.tsfile.read.TsFileSequenceReader;
import org.apache.tsfile.read.common.Field;
import org.apache.tsfile.read.common.Path;
import org.apache.tsfile.read.common.RowRecord;
import org.apache.tsfile.read.common.TimeRange;
import org.apache.tsfile.read.expression.IExpression;
import org.apache.tsfile.read.expression.QueryExpression;
import org.apache.tsfile.read.expression.impl.BinaryExpression;
import org.apache.tsfile.read.expression.impl.GlobalTimeExpression;
import org.apache.tsfile.read.expression.impl.SingleSeriesExpression;
import org.apache.tsfile.read.filter.factory.TimeFilterApi;
import org.apache.tsfile.read.filter.factory.ValueFilterApi;
import org.apache.tsfile.read.query.dataset.QueryDataSet;
import org.apache.tsfile.utils.Binary;
import org.apache.tsfile.utils.DateUtils;
import org.apache.tsfile.write.TsFileWriter;
import org.apache.tsfile.write.record.Tablet;
import org.apache.tsfile.write.schema.IMeasurementSchema;
import org.apache.tsfile.write.schema.MeasurementSchema;
import org.apache.tsfile.write.schema.Schema;

import org.junit.Assume;
import org.junit.Test;

import java.io.File;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Random;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.fail;

/**
 * Shardable M6 P0 public-entry executor.
 *
 * <p>The same source is copied into the detached frozen-B0 worktree. The B0 action uses only APIs
 * present at the frozen commit and emits independently checked v4 fixtures. The final action runs
 * on the DataNode test classpath so it can persist and re-read the real IoTDB {@code .mods2}
 * format, then supplies those trusted ranges to public TsFile reader options. Final-only APIs are
 * invoked reflectively so this source still compiles unchanged at B0.
 */
public class M6P0PublicExecutorTest {

  private static final String MATRIX_SCHEMA = "CCDB-M6-P0-MATRIX-1";
  private static final String RESULT_SCHEMA = "CCDB-M6-P0-RESULT-2";
  private static final String B0_SCHEMA = "CCDB-M6-P0-B0-OBSERVATION-1";
  private static final String DEVICE_NAME = "root.confidential.m6.d1";
  private static final IDeviceID DEVICE =
      IDeviceID.Factory.DEFAULT_FACTORY.create(DEVICE_NAME);
  private static final String MEASUREMENT = "value";
  private static final int PAGE_POINTS = 32;
  private static final byte[] MASTER_KEY =
      "m6-p0-public-executor-master-key".getBytes(StandardCharsets.UTF_8);
  private static final String EMPTY_SHA256 =
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

  private static final String RESULT_HEADER =
      String.join(
          ",",
          "schema_version",
          "source_identity",
          "matrix_key",
          "file_format",
          "file_variant",
          "writer_identity",
          "reader_identity",
          "b0_reader_identity",
          "dataset_seed",
          "dataset_sha256",
          "fixture_path",
          "fixture_sha256",
          "deletion_metadata_path",
          "deletion_metadata_sha256",
          "deletion_metadata_kind",
          "b0_observation_path",
          "b0_observation_sha256",
          "encoding",
          "data_type",
          "distribution",
          "aligned",
          "page_count",
          "chunk_count",
          "actual_page_count",
          "actual_chunk_count",
          "input_order",
          "scan_order",
          "null_density",
          "deletion_shape",
          "query_type",
          "aggregation_kind",
          "aggregation_execution_layer",
          "oracle_execution_layer",
          "expected_execution_mode",
          "actual_execution_mode",
          "reader_report_mode",
          "fallback_reason",
          "selective_basis",
          "expected_row_count",
          "actual_row_count",
          "expected_result_digest",
          "actual_result_digest",
          "selected_ciphertext_bytes",
          "available_ciphertext_bytes",
          "opened_segment_count",
          "publication_result",
          "reader_entrypoint",
          "secure_legacy_retry",
          "actual_file_version",
          "test_status",
          "error_category",
          "elapsed_time",
          "result_log",
          "result_log_sha256");

  private static final String B0_HEADER =
      String.join(
          ",",
          "schema_version",
          "matrix_key",
          "writer_identity",
          "reader_identity",
          "dataset_seed",
          "dataset_sha256",
          "fixture_path",
          "fixture_sha256",
          "raw_row_count",
          "raw_result_digest",
          "file_version",
          "status");

  @Test
  public void executeConfiguredShard() throws Exception {
    Assume.assumeTrue(Boolean.getBoolean("confidential.m6.executor.enabled"));
    String action = required("confidential.m6.action");
    File matrix = new File(required("confidential.m6.matrix")).getAbsoluteFile();
    File evidence = new File(required("confidential.m6.evidenceDir")).getAbsoluteFile();
    int shardCount = positiveInt("confidential.m6.shardCount");
    int shardIndex = nonNegativeInt("confidential.m6.shardIndex");
    if (shardIndex >= shardCount) {
      throw new IllegalArgumentException("shard index must be less than shard count");
    }
    boolean resume = Boolean.getBoolean("confidential.m6.resume");
    int smokePerVariant = Integer.getInteger("confidential.m6.smokePerVariant", 0);
    List<MatrixRow> selected =
        selectedRows(readMatrix(matrix), shardCount, shardIndex, smokePerVariant);
    if ("b0_fixtures".equals(action)) {
      runB0Fixtures(selected, evidence, resume);
    } else if ("execute".equals(action)) {
      runFinalExecutor(selected, evidence, resume);
    } else {
      throw new IllegalArgumentException("unknown M6 action: " + action);
    }
  }

  private static void runB0Fixtures(List<MatrixRow> selected, File evidence, boolean resume)
      throws Exception {
    String b0Identity = required("confidential.m6.b0Identity");
    File fixtures = new File(evidence, "fixtures/b0");
    File rowsDirectory = new File(evidence, "b0-observations/rows");
    Files.createDirectories(fixtures.toPath());
    Files.createDirectories(rowsDirectory.toPath());
    List<MatrixRow> b0Rows = new ArrayList<>();
    List<String> failures = new ArrayList<>();
    for (MatrixRow row : selected) {
      if (!"B0_V4".equals(row.get("file_format"))) {
        continue;
      }
      b0Rows.add(row);
      File rowFile = new File(rowsDirectory, row.key() + ".csv");
      if (resume && isPassRow(rowFile, B0_HEADER)) {
        continue;
      }
      try {
        DataSet data = DataSet.create(row);
        File fixture = new File(fixtures, row.key() + ".tsfile");
        writeFixture(row, data, fixture, false);
        ReadResult raw = readProjection(fixture, row, Collections.emptyList(), false);
        ReadResult expected = rawVisible(data, row);
        requireSame(expected, raw, "B0 public raw reader");
        Map<String, String> values = new LinkedHashMap<>();
        values.put("schema_version", B0_SCHEMA);
        values.put("matrix_key", row.key());
        values.put("writer_identity", b0Identity);
        values.put("reader_identity", b0Identity);
        values.put("dataset_seed", Long.toUnsignedString(data.seed));
        values.put("dataset_sha256", data.datasetSha256);
        values.put("fixture_path", relative(evidence, fixture));
        values.put("fixture_sha256", sha256(fixture));
        values.put("raw_row_count", Long.toString(raw.rowCount));
        values.put("raw_result_digest", raw.digest);
        values.put("file_version", Integer.toString(fileVersion(fixture)));
        values.put("status", "PASS");
        atomicCsv(rowFile, B0_HEADER, values);
      } catch (Throwable failure) {
        failures.add(row.key() + ": " + classify(failure));
        appendFailureLog(evidence, row.key(), failure);
        writeB0Failure(rowFile, row, b0Identity, failure);
      }
    }
    consolidate(rowsDirectory, new File(evidence, shardName("b0-observations")), B0_HEADER, b0Rows);
    if (!failures.isEmpty()) {
      fail(String.join("; ", failures));
    }
  }

  private static void runFinalExecutor(List<MatrixRow> selected, File evidence, boolean resume)
      throws Exception {
    String sourceIdentity = required("confidential.m6.sourceIdentity");
    String b0Identity = required("confidential.m6.b0Identity");
    File rowsDirectory = new File(evidence, "row-results/rows");
    Files.createDirectories(rowsDirectory.toPath());
    List<String> failures = new ArrayList<>();
    for (MatrixRow row : selected) {
      File rowFile = new File(rowsDirectory, row.key() + ".csv");
      if (resume && isPassRow(rowFile, RESULT_HEADER)) {
        continue;
      }
      long started = System.nanoTime();
      try {
        executeOne(row, evidence, sourceIdentity, b0Identity, rowFile, started);
      } catch (Throwable failure) {
        failures.add(row.key() + ": " + classify(failure));
        File log = appendFailureLog(evidence, row.key(), failure);
        writeResultFailure(
            rowFile, row, evidence, sourceIdentity, b0Identity, log, failure, started);
      }
    }
    consolidate(
        rowsDirectory, new File(evidence, shardName("m6-p0-results")), RESULT_HEADER, selected);
    if (!failures.isEmpty()) {
      fail(String.join("; ", failures));
    }
  }

  private static void executeOne(
      MatrixRow row,
      File evidence,
      String sourceIdentity,
      String b0Identity,
      File rowFile,
      long started)
      throws Exception {
    DataSet data = DataSet.create(row);
    String format = row.get("file_format");
    String fixtureVariant = "B0_V4".equals(format) ? "b0" : format.toLowerCase(Locale.ROOT);
    File fixture =
        new File(evidence, "fixtures/" + fixtureVariant + "/" + row.key() + ".tsfile");
    File b0Observation =
        new File(evidence, "b0-observations/rows/" + row.key() + ".csv");
    if ("B0_V4".equals(format)) {
      verifyB0Observation(row, data, evidence, fixture, b0Observation, b0Identity);
    } else {
      writeFixture(row, data, fixture, "SECURE_V5".equals(format));
    }
    int actualVersion = fileVersion(fixture);
    assertEquals("SECURE_V5".equals(format) ? 5 : 4, actualVersion);

    File mods = new File(evidence, "deletions/" + row.key() + ".tsfile.mods2");
    List<TimeRange> intendedDeletions = deletionRanges(row, data.rows.size());
    List<TimeRange> persistedDeletions = writeAndReadOfficialMods(mods, intendedDeletions);
    assertRangesEqual(intendedDeletions, persistedDeletions);

    Oracle oracle = Oracle.evaluate(row, data, persistedDeletions);
    Actual actual = executePublic(row, fixture, persistedDeletions);
    long expectedChunks = Long.parseLong(row.get("chunk_count"));
    long expectedPages = Long.parseLong(row.get("page_count"));
    boolean allNull = "1".equals(row.get("null_density"));
    boolean validChunkShape =
        allNull
            ? actual.chunkCount == 0 || actual.chunkCount == expectedChunks
            : actual.chunkCount == expectedChunks;
    if (!validChunkShape) {
      throw new AssertionError(
          "physical chunk shape mismatch expected="
              + expectedChunks
              + " actual="
              + actual.chunkCount);
    }
    if ("SECURE_V5".equals(format)
        && Boolean.parseBoolean(row.get("aligned"))
        && actual.chunkCount > 0
        && actual.pageCount < expectedPages) {
      throw new AssertionError(
          "authenticated page shape mismatch expected-at-least="
              + expectedPages
              + " actual="
              + actual.pageCount);
    }
    if (oracle.rowCount != actual.rowCount || !oracle.digest.equals(actual.digest)) {
      throw new AssertionError(
          "oracle mismatch expected="
              + oracle.rowCount
              + "/"
              + oracle.digest
              + " actual="
              + actual.rowCount
              + "/"
              + actual.digest);
    }
    if (!row.get("expected_execution_mode").equals(actual.executionMode)
        || !row.get("expected_fallback_reason").equals(actual.fallbackReason)) {
      throw new AssertionError(
          "execution mismatch expected="
              + row.get("expected_execution_mode")
              + "/"
              + row.get("expected_fallback_reason")
              + " actual="
              + actual.executionMode
              + "/"
              + actual.fallbackReason);
    }
    if (!"NONE".equals(row.get("aggregation_kind"))
        && !"ENGINE".equals(actual.aggregationLayer)) {
      throw new AssertionError("main aggregation did not execute in ENGINE");
    }

    File log = passLog(evidence, row, actual, oracle);
    Map<String, String> values = baseResultValues(row, sourceIdentity, b0Identity);
    values.put("dataset_seed", Long.toUnsignedString(data.seed));
    values.put("dataset_sha256", data.datasetSha256);
    values.put("fixture_path", relative(evidence, fixture));
    values.put("fixture_sha256", sha256(fixture));
    values.put("deletion_metadata_path", relative(evidence, mods));
    values.put("deletion_metadata_sha256", sha256(mods));
    values.put(
        "deletion_metadata_kind",
        persistedDeletions.isEmpty() ? "IOTDB_MODS2_EMPTY" : "IOTDB_MODS2");
    values.put(
        "b0_observation_path", "B0_V4".equals(format) ? relative(evidence, b0Observation) : "NONE");
    values.put(
        "b0_observation_sha256", "B0_V4".equals(format) ? sha256(b0Observation) : EMPTY_SHA256);
    values.put("actual_page_count", Long.toString(actual.pageCount));
    values.put("actual_chunk_count", Long.toString(actual.chunkCount));
    values.put("aggregation_execution_layer", actual.aggregationLayer);
    values.put("oracle_execution_layer", "HARNESS_REFERENCE");
    values.put("actual_execution_mode", actual.executionMode);
    values.put("reader_report_mode", actual.readerReportMode);
    values.put("fallback_reason", actual.fallbackReason);
    values.put("selective_basis", actual.selectiveBasis);
    values.put("expected_row_count", Long.toString(oracle.rowCount));
    values.put("actual_row_count", Long.toString(actual.rowCount));
    values.put("expected_result_digest", oracle.digest);
    values.put("actual_result_digest", actual.digest);
    values.put("selected_ciphertext_bytes", Long.toString(actual.selectedCiphertextBytes));
    values.put("available_ciphertext_bytes", Long.toString(actual.availableCiphertextBytes));
    values.put("opened_segment_count", Long.toString(actual.openedSegmentCount));
    values.put("publication_result", "PUBLISHED_COMPLETE");
    values.put(
        "reader_entrypoint",
        "NONE".equals(row.get("aggregation_kind"))
            ? "TsFileReader.query"
            : "TsFileReader.aggregate");
    values.put("secure_legacy_retry", "false");
    values.put("actual_file_version", Integer.toString(actualVersion));
    values.put("test_status", "PASS");
    values.put("error_category", "NONE");
    values.put("elapsed_time", Long.toString(System.nanoTime() - started));
    values.put("result_log", relative(evidence, log));
    values.put("result_log_sha256", sha256(log));
    atomicCsv(rowFile, RESULT_HEADER, values);
  }

  private static Actual executePublic(MatrixRow row, File fixture, List<TimeRange> deletions)
      throws Exception {
    Object secureConfig = "SECURE_V5".equals(row.get("file_format")) ? secureConfig(row) : null;
    try {
      TsFileSequenceReader sequenceReader = openSequenceReader(fixture, secureConfig);
      try (TsFileSequenceReader closeable = sequenceReader;
          TsFileReader reader = new TsFileReader(sequenceReader)) {
        QueryExpression expression = queryExpression(row, DataSet.create(row));
        Object options = queryOptions(row, deletions);
        String aggregation = row.get("aggregation_kind");
        long pageCount = securePageCount(fixture, secureConfig);
        long chunkCount = chunkCount(sequenceReader);
        if ("NONE".equals(aggregation)) {
          QueryDataSet dataSet = invokeQuery(reader, expression, options);
          ReadResult result = consume(dataSet, TSDataType.valueOf(row.get("data_type")));
          Report report = executionReport(reader, row);
          return Actual.rows(result, report, pageCount, chunkCount);
        }
        Object aggregateResult =
            invokeAggregate(
                reader,
                expression,
                aggregation,
                options,
                TSDataType.valueOf(row.get("data_type")));
        String layer =
            aggregateResult.getClass().getMethod("getExecutionLayer").invoke(aggregateResult).toString();
        Object value = aggregateResult.getClass().getMethod("getValue").invoke(aggregateResult);
        long count =
            ((Number)
                    aggregateResult
                        .getClass()
                        .getMethod("getNonNullValueCount")
                        .invoke(aggregateResult))
                .longValue();
        String digest = aggregateDigest(aggregation, row.get("data_type"), count, value);
        Report report = executionReport(reader, row);
        return Actual.aggregate(digest, layer, report, pageCount, chunkCount);
      }
    } finally {
      closeSecureConfig(secureConfig);
    }
  }

  private static QueryDataSet invokeQuery(
      TsFileReader reader, QueryExpression expression, Object options) throws Exception {
    if (options == null) {
      return reader.query(expression);
    }
    return (QueryDataSet)
        TsFileReader.class
            .getMethod("query", QueryExpression.class, options.getClass())
            .invoke(reader, expression, options);
  }

  @SuppressWarnings({"rawtypes", "unchecked"})
  private static Object invokeAggregate(
      TsFileReader reader,
      QueryExpression expression,
      String aggregation,
      Object options,
      TSDataType inputDataType)
      throws Exception {
    Class<? extends Enum> aggregationClass =
        Class.forName("org.apache.tsfile.read.query.executor.TsFileAggregation")
            .asSubclass(Enum.class);
    Object aggregationValue = Enum.valueOf(aggregationClass, aggregation);
    if (options == null) {
      return TsFileReader.class
          .getMethod("aggregate", QueryExpression.class, aggregationClass, TSDataType.class)
          .invoke(reader, expression, aggregationValue, inputDataType);
    }
    return TsFileReader.class
        .getMethod(
            "aggregate",
            QueryExpression.class,
            aggregationClass,
            options.getClass(),
            TSDataType.class)
        .invoke(reader, expression, aggregationValue, options, inputDataType);
  }

  @SuppressWarnings({"rawtypes", "unchecked"})
  private static Object queryOptions(MatrixRow row, List<TimeRange> deletions) throws Exception {
    boolean descending = "descending".equals(row.get("scan_order"));
    boolean paginated = "offset_limit".equals(row.get("query_type"));
    if (!descending && !paginated && deletions.isEmpty()) {
      return null;
    }
    Class<?> optionsClass = Class.forName("org.apache.tsfile.read.TsFileQueryOptions");
    Object builder = optionsClass.getMethod("builder").invoke(null);
    Class<? extends Enum> orderClass =
        Class.forName("org.apache.tsfile.read.TsFileQueryOptions$ScanOrder").asSubclass(Enum.class);
    Object order = Enum.valueOf(orderClass, descending ? "DESCENDING" : "ASCENDING");
    builder.getClass().getMethod("scanOrder", orderClass).invoke(builder, order);
    builder
        .getClass()
        .getMethod("offset", long.class)
        .invoke(builder, Long.parseLong(row.get("offset")));
    builder
        .getClass()
        .getMethod("limit", long.class)
        .invoke(builder, Long.parseLong(row.get("limit")));
    builder.getClass().getMethod("deletionIntervals", List.class).invoke(builder, deletions);
    return builder.getClass().getMethod("build").invoke(builder);
  }

  private static Report executionReport(TsFileReader reader, MatrixRow row) throws Exception {
    Object report = reader.getClass().getMethod("getLastQueryExecutionReport").invoke(reader);
    String readerMode = report.getClass().getMethod("getMode").invoke(report).toString();
    String mode = "B0_V4".equals(row.get("file_format")) ? "LEGACY_V4" : readerMode;
    return new Report(
        mode,
        readerMode,
        report.getClass().getMethod("getFallbackReason").invoke(report).toString(),
        longGetter(report, "getSelectedCiphertextBytes"),
        longGetter(report, "getAvailableCiphertextBytes"),
        longGetter(report, "getOpenedSegmentCount"));
  }

  private static long longGetter(Object value, String method) throws Exception {
    return ((Number) value.getClass().getMethod(method).invoke(value)).longValue();
  }

  private static QueryExpression queryExpression(MatrixRow row, DataSet data) {
    Path selected = new Path(DEVICE, MEASUREMENT, true);
    String queryType = row.get("query_type");
    IExpression time = timeExpression(row, data.rows.size());
    IExpression value = valueExpression(row, data);
    IExpression expression;
    if ("value_predicate".equals(queryType)) {
      expression = value;
    } else if ("time_value_predicate".equals(queryType)) {
      expression = BinaryExpression.and(time, value);
    } else if (Arrays.asList("point", "narrow", "time_1pct", "time_10pct", "time_50pct")
        .contains(queryType)) {
      expression = time;
    } else if ("empty_result".equals(row.get("result_shape"))) {
      expression = new GlobalTimeExpression(TimeFilterApi.gt(data.rows.size()));
    } else if ("tail_pack_or_run".equals(row.get("result_shape"))) {
      expression =
          new GlobalTimeExpression(TimeFilterApi.gtEq(Math.max(0, data.rows.size() - 7)));
    } else {
      expression = null;
    }
    // Legacy filtered execution removes paths with no physical chunk (notably an all-null
    // non-aligned series). The public expression must therefore own a mutable path list.
    return QueryExpression.create(new ArrayList<>(Collections.singletonList(selected)), expression);
  }

  private static IExpression timeExpression(MatrixRow row, int rowCount) {
    if ("empty_result".equals(row.get("result_shape"))) {
      return new GlobalTimeExpression(TimeFilterApi.gt(rowCount));
    }
    if ("full_result".equals(row.get("result_shape"))) {
      return new GlobalTimeExpression(TimeFilterApi.between(0, rowCount - 1));
    }
    int selected =
        Math.max(1, (int) Math.ceil(rowCount * Double.parseDouble(row.get("selectivity"))));
    if ("tail_pack_or_run".equals(row.get("result_shape"))) {
      return new GlobalTimeExpression(TimeFilterApi.between(rowCount - selected, rowCount - 1));
    }
    int start = Math.max(0, (rowCount - selected) / 2);
    return new GlobalTimeExpression(TimeFilterApi.between(start, start + selected - 1));
  }

  private static IExpression valueExpression(MatrixRow row, DataSet data) {
    TSDataType type = TSDataType.valueOf(row.get("data_type"));
    Object threshold = threshold(row, data, type);
    if (type == TSDataType.BOOLEAN && "empty_result".equals(row.get("result_shape"))) {
      return new SingleSeriesExpression(
          new Path(DEVICE, MEASUREMENT, true),
          ValueFilterApi.gt(ValueFilterApi.DEFAULT_MEASUREMENT_INDEX, threshold, type));
    }
    return new SingleSeriesExpression(
        new Path(DEVICE, MEASUREMENT, true),
        ValueFilterApi.gtEq(ValueFilterApi.DEFAULT_MEASUREMENT_INDEX, threshold, type));
  }

  private static Object threshold(MatrixRow row, DataSet data, TSDataType type) {
    String shape = row.get("result_shape");
    if ("empty_result".equals(shape)) {
      switch (type) {
        case BOOLEAN:
          return true;
        case INT32:
        case DATE:
          return Integer.MAX_VALUE;
        case INT64:
        case TIMESTAMP:
          return Long.MAX_VALUE;
        case FLOAT:
          return Float.POSITIVE_INFINITY;
        case DOUBLE:
          return Double.POSITIVE_INFINITY;
        case TEXT:
        case STRING:
          return new Binary("zzzzzzzz", StandardCharsets.UTF_8);
        default:
          throw new IllegalArgumentException(type.toString());
      }
    }
    if ("full_result".equals(shape)) {
      switch (type) {
        case BOOLEAN:
          return false;
        case INT32:
        case DATE:
          return Integer.MIN_VALUE;
        case INT64:
        case TIMESTAMP:
          return Long.MIN_VALUE;
        case FLOAT:
          return Float.NEGATIVE_INFINITY;
        case DOUBLE:
          return Double.NEGATIVE_INFINITY;
        case TEXT:
        case STRING:
          return Binary.EMPTY_VALUE;
        default:
          throw new IllegalArgumentException(type.toString());
      }
    }
    for (int index = data.rows.size() / 2; index < data.rows.size(); index++) {
      if (data.rows.get(index).value != null) {
        return filterValue(data.rows.get(index).value, type);
      }
    }
    return threshold(rowWithResultShape(row, "full_result"), data, type);
  }

  private static MatrixRow rowWithResultShape(MatrixRow row, String shape) {
    Map<String, String> values = new LinkedHashMap<>(row.values);
    values.put("result_shape", shape);
    return new MatrixRow(values, row.index);
  }

  private static Object filterValue(Object value, TSDataType type) {
    if (type == TSDataType.TEXT || type == TSDataType.STRING) {
      return new Binary(value.toString(), StandardCharsets.UTF_8);
    }
    if (type == TSDataType.DATE) {
      return DateUtils.parseDateExpressionToInt((LocalDate) value);
    }
    return value;
  }

  private static void writeFixture(MatrixRow row, DataSet data, File fixture, boolean secure)
      throws Exception {
    Files.createDirectories(fixture.getParentFile().toPath());
    Files.deleteIfExists(fixture.toPath());
    TSDataType type = TSDataType.valueOf(row.get("data_type"));
    TSEncoding encoding = TSEncoding.valueOf(row.get("encoding"));
    Map<String, String> encodingProperties = null;
    if (type == TSDataType.FLOAT || type == TSDataType.DOUBLE) {
      encodingProperties = Collections.singletonMap("max_point_number", "2");
    }
    MeasurementSchema measurement =
        new MeasurementSchema(
            MEASUREMENT,
            type,
            encoding,
            CompressionType.UNCOMPRESSED,
            encodingProperties);
    TSFileConfig config = new TSFileConfig();
    config.setMaxNumberOfPointsInPage(PAGE_POINTS);
    config.setGroupSizeInByte(128 * 1024 * 1024);
    config.setTimeEncoder(TSEncoding.TS_2DIFF.name());
    config.setCompressor(CompressionType.UNCOMPRESSED.name());
    Object secureConfig = secure ? secureConfig(row) : null;
    TSFileConfig sharedConfig = TSFileDescriptor.getInstance().getConfig();
    int previousPagePoints = sharedConfig.getMaxNumberOfPointsInPage();
    String previousTimeEncoder = sharedConfig.getTimeEncoder();
    CompressionType previousCompressor = sharedConfig.getCompressor();
    sharedConfig.setMaxNumberOfPointsInPage(PAGE_POINTS);
    sharedConfig.setTimeEncoder(TSEncoding.TS_2DIFF.name());
    sharedConfig.setCompressor(CompressionType.UNCOMPRESSED.name());
    try {
      try (TsFileWriter writer = openWriter(fixture, config, secureConfig)) {
        if (Boolean.parseBoolean(row.get("aligned"))) {
          writer.registerAlignedTimeseries(
              new Path(DEVICE), Collections.singletonList(measurement));
        } else {
          writer.registerTimeseries(new Path(DEVICE), measurement);
        }
        int split =
            Integer.parseInt(row.get("chunk_count")) > 1
                ? data.rows.size() / 2
                : data.rows.size();
        writeTablet(writer, measurement, data.rows.subList(0, split), row);
        if (split < data.rows.size()) {
          writer.flush();
          writeTablet(writer, measurement, data.rows.subList(split, data.rows.size()), row);
        }
      }
    } finally {
      sharedConfig.setMaxNumberOfPointsInPage(previousPagePoints);
      sharedConfig.setTimeEncoder(previousTimeEncoder);
      sharedConfig.setCompressor(previousCompressor.name());
      closeSecureConfig(secureConfig);
    }
  }

  private static TsFileWriter openWriter(File fixture, TSFileConfig config, Object secureConfig)
      throws Exception {
    if (secureConfig == null) {
      return new TsFileWriter(fixture, new Schema(), config);
    }
    return (TsFileWriter)
        TsFileWriter.class
            .getConstructor(File.class, Schema.class, TSFileConfig.class, secureConfig.getClass())
            .newInstance(fixture, new Schema(), config, secureConfig);
  }

  private static void writeTablet(
      TsFileWriter writer, IMeasurementSchema measurement, List<DataRow> rows, MatrixRow matrix)
      throws Exception {
    if (rows.isEmpty()) {
      return;
    }
    Tablet tablet = new Tablet(DEVICE_NAME, Collections.singletonList(measurement), rows.size());
    for (int index = 0; index < rows.size(); index++) {
      DataRow row = rows.get(index);
      tablet.addTimestamp(index, row.timestamp);
      tablet.addValue(MEASUREMENT, index, row.value);
    }
    if (Boolean.parseBoolean(matrix.get("aligned"))) {
      writer.writeAligned(tablet);
    } else {
      writer.writeTree(tablet);
    }
  }

  private static Object secureConfig(MatrixRow row) throws Exception {
    Class<?> configClass = Class.forName("org.apache.tsfile.encrypt.segment.AuthenticatedTsFileConfig");
    Object builder = configClass.getMethod("builder", byte[].class).invoke(null, (Object) MASTER_KEY);
    long seed = DataSet.seed(row);
    builder
        .getClass()
        .getMethod("externalGeneration", long.class)
        .invoke(builder, Math.floorMod(seed, Long.MAX_VALUE - 1) + 1);
    builder
        .getClass()
        .getMethod("fileEpoch", long.class)
        .invoke(builder, Math.floorMod(seed ^ 0x5a5a5a5a5a5a5a5aL, Long.MAX_VALUE - 1) + 1);
    Class<?> telemetryClass = Class.forName("org.apache.tsfile.encrypt.segment.SecureTelemetry");
    Object telemetry =
        Class.forName("org.apache.tsfile.encrypt.segment.InMemorySecureTelemetry")
            .getConstructor()
            .newInstance();
    builder.getClass().getMethod("telemetry", telemetryClass).invoke(builder, telemetry);
    Class<? extends Enum> layoutClass =
        Class.forName("org.apache.tsfile.encrypt.segment.SegmentLayoutMode")
            .asSubclass(Enum.class);
    Object forcedSegmented = Enum.valueOf(layoutClass, "FORCE_SEGMENTED");
    builder
        .getClass()
        .getMethod("segmentLayoutMode", layoutClass)
        .invoke(builder, forcedSegmented);
    return builder.getClass().getMethod("build").invoke(builder);
  }

  private static TsFileSequenceReader openSequenceReader(File fixture, Object secureConfig)
      throws Exception {
    if (secureConfig == null) {
      return new TsFileSequenceReader(fixture.getAbsolutePath());
    }
    return (TsFileSequenceReader)
        TsFileSequenceReader.class
            .getConstructor(String.class, secureConfig.getClass())
            .newInstance(fixture.getAbsolutePath(), secureConfig);
  }

  private static void closeSecureConfig(Object secureConfig) throws Exception {
    if (secureConfig instanceof AutoCloseable) {
      ((AutoCloseable) secureConfig).close();
    }
  }

  private static ReadResult readProjection(
      File fixture, MatrixRow row, List<TimeRange> deletions, boolean useOptions) throws Exception {
    Object secureConfig = "SECURE_V5".equals(row.get("file_format")) ? secureConfig(row) : null;
    try {
      TsFileSequenceReader sequenceReader = openSequenceReader(fixture, secureConfig);
      try (TsFileSequenceReader closeable = sequenceReader;
          TsFileReader reader = new TsFileReader(sequenceReader)) {
        QueryExpression expression =
            QueryExpression.create(
                Collections.singletonList(new Path(DEVICE, MEASUREMENT, true)), null);
        QueryDataSet dataSet =
            useOptions ? invokeQuery(reader, expression, queryOptions(row, deletions)) : reader.query(expression);
        return consume(dataSet, TSDataType.valueOf(row.get("data_type")));
      }
    } finally {
      closeSecureConfig(secureConfig);
    }
  }

  private static ReadResult consume(QueryDataSet dataSet, TSDataType type) throws Exception {
    MessageDigest digest = MessageDigest.getInstance("SHA-256");
    long rows = 0;
    while (dataSet.hasNext()) {
      RowRecord row = dataSet.next();
      Field field = row.getFields().get(0);
      updateDigest(digest, row.getTimestamp(), fieldValue(field, type), type);
      rows++;
    }
    return new ReadResult(rows, hex(digest.digest()));
  }

  private static ReadResult rawVisible(DataSet data, MatrixRow row) throws Exception {
    List<DataRow> visible = new ArrayList<>();
    for (DataRow item : data.rows) {
      // A public single-measurement query does not publish timestamps whose selected value is null,
      // including aligned files. The aligned time column is physical layout, not a result row by
      // itself.
      if (item.value != null) {
        visible.add(item);
      }
    }
    return digestRows(visible, TSDataType.valueOf(row.get("data_type")));
  }

  private static ReadResult digestRows(List<DataRow> rows, TSDataType type) throws Exception {
    MessageDigest digest = MessageDigest.getInstance("SHA-256");
    for (DataRow row : rows) {
      updateDigest(digest, row.timestamp, row.value, type);
    }
    return new ReadResult(rows.size(), hex(digest.digest()));
  }

  private static void updateDigest(
      MessageDigest digest, long timestamp, Object value, TSDataType type) {
    digest.update(ByteBuffer.allocate(Long.BYTES).putLong(timestamp).array());
    digest.update((byte) (value == null ? 0 : 1));
    if (value == null) {
      return;
    }
    switch (type) {
      case BOOLEAN:
        digest.update((byte) ((Boolean) value ? 1 : 0));
        break;
      case INT32:
        digest.update(ByteBuffer.allocate(Integer.BYTES).putInt((Integer) value).array());
        break;
      case DATE:
        digest.update(
            ByteBuffer.allocate(Integer.BYTES)
                .putInt(DateUtils.parseDateExpressionToInt((LocalDate) value))
                .array());
        break;
      case INT64:
      case TIMESTAMP:
        digest.update(ByteBuffer.allocate(Long.BYTES).putLong((Long) value).array());
        break;
      case FLOAT:
        digest.update(
            ByteBuffer.allocate(Integer.BYTES)
                .putInt(Float.floatToRawIntBits((Float) value))
                .array());
        break;
      case DOUBLE:
        digest.update(
            ByteBuffer.allocate(Long.BYTES)
                .putLong(Double.doubleToRawLongBits((Double) value))
                .array());
        break;
      case TEXT:
      case STRING:
        byte[] bytes = value.toString().getBytes(StandardCharsets.UTF_8);
        digest.update(ByteBuffer.allocate(Integer.BYTES).putInt(bytes.length).array());
        digest.update(bytes);
        break;
      default:
        throw new IllegalArgumentException(type.toString());
    }
  }

  private static Object fieldValue(Field field, TSDataType type) {
    if (field == null || field.getDataType() == null) {
      return null;
    }
    switch (type) {
      case BOOLEAN:
        return field.getBoolV();
      case INT32:
        return field.getIntV();
      case DATE:
        return field.getDateV();
      case INT64:
      case TIMESTAMP:
        return field.getLongV();
      case FLOAT:
        return field.getFloatV();
      case DOUBLE:
        return field.getDoubleV();
      case TEXT:
      case STRING:
        return field.getBinaryV().getStringValue(StandardCharsets.UTF_8);
      default:
        throw new IllegalArgumentException(type.toString());
    }
  }

  private static List<TimeRange> writeAndReadOfficialMods(File file, List<TimeRange> ranges)
      throws Exception {
    Files.createDirectories(file.getParentFile().toPath());
    Files.deleteIfExists(file.toPath());
    if (ranges.isEmpty()) {
      Files.write(file.toPath(), new byte[0]);
      return Collections.emptyList();
    }
    Class<?> pathClass = Class.forName("org.apache.iotdb.commons.path.MeasurementPath");
    Object path = pathClass.getConstructor(String.class).newInstance(DEVICE_NAME + "." + MEASUREMENT);
    Class<?> entryClass =
        Class.forName("org.apache.iotdb.db.storageengine.dataregion.modification.ModEntry");
    Class<?> deletionClass =
        Class.forName("org.apache.iotdb.db.storageengine.dataregion.modification.TreeDeletionEntry");
    Class<?> modsClass =
        Class.forName("org.apache.iotdb.db.storageengine.dataregion.modification.ModificationFile");
    Object mods = modsClass.getConstructor(File.class, boolean.class).newInstance(file, false);
    try {
      Method write = modsClass.getMethod("write", entryClass);
      for (TimeRange range : ranges) {
        Object deletion =
            deletionClass
                .getConstructor(pathClass, long.class, long.class)
                .newInstance(path, range.getMin(), range.getMax());
        write.invoke(mods, deletion);
      }
    } finally {
      ((AutoCloseable) mods).close();
    }
    Object reader = modsClass.getConstructor(File.class, boolean.class).newInstance(file, false);
    List<TimeRange> result = new ArrayList<>();
    try {
      for (Object entry : (List<?>) modsClass.getMethod("getAllMods").invoke(reader)) {
        long start = ((Number) entry.getClass().getMethod("getStartTime").invoke(entry)).longValue();
        long end = ((Number) entry.getClass().getMethod("getEndTime").invoke(entry)).longValue();
        result.add(new TimeRange(start, end));
      }
    } finally {
      ((AutoCloseable) reader).close();
    }
    return TimeRange.sortAndMerge(result);
  }

  private static List<TimeRange> deletionRanges(MatrixRow row, int rowCount) {
    String shape = row.get("deletion_shape");
    if ("none".equals(shape)) {
      return Collections.emptyList();
    }
    List<TimeRange> ranges = new ArrayList<>();
    if ("single_interval".equals(shape)) {
      ranges.add(range(rowCount / 3, rowCount / 3 + 5, rowCount));
    } else if ("multiple_intervals".equals(shape)) {
      ranges.add(range(rowCount / 5, rowCount / 5 + 3, rowCount));
      ranges.add(range((rowCount * 3) / 5, (rowCount * 3) / 5 + 4, rowCount));
    } else if ("page_boundary".equals(shape)) {
      ranges.add(range(PAGE_POINTS - 1, PAGE_POINTS + 1, rowCount));
    } else if ("chunk_boundary".equals(shape)) {
      ranges.add(range(rowCount / 2 - 1, rowCount / 2 + 1, rowCount));
    } else {
      throw new IllegalArgumentException("unknown deletion shape: " + shape);
    }
    return TimeRange.sortAndMerge(ranges);
  }

  private static TimeRange range(int start, int end, int rowCount) {
    return new TimeRange(Math.max(0, start), Math.min(rowCount - 1, end));
  }

  private static void assertRangesEqual(List<TimeRange> expected, List<TimeRange> actual) {
    assertEquals(expected.size(), actual.size());
    for (int index = 0; index < expected.size(); index++) {
      assertEquals(expected.get(index).getMin(), actual.get(index).getMin());
      assertEquals(expected.get(index).getMax(), actual.get(index).getMax());
    }
  }

  private static void verifyB0Observation(
      MatrixRow row,
      DataSet data,
      File evidence,
      File fixture,
      File observation,
      String b0Identity)
      throws Exception {
    Map<String, String> values = singleCsvRow(observation, B0_HEADER);
    assertEquals(B0_SCHEMA, values.get("schema_version"));
    assertEquals(row.key(), values.get("matrix_key"));
    assertEquals(b0Identity, values.get("writer_identity"));
    assertEquals(b0Identity, values.get("reader_identity"));
    assertEquals(Long.toUnsignedString(data.seed), values.get("dataset_seed"));
    assertEquals(data.datasetSha256, values.get("dataset_sha256"));
    assertEquals(relative(evidence, fixture), values.get("fixture_path"));
    assertEquals(sha256(fixture), values.get("fixture_sha256"));
    assertEquals("4", values.get("file_version"));
    assertEquals("PASS", values.get("status"));
    ReadResult finalRaw = readProjection(fixture, row, Collections.emptyList(), false);
    assertEquals(Long.parseLong(values.get("raw_row_count")), finalRaw.rowCount);
    assertEquals(values.get("raw_result_digest"), finalRaw.digest);
  }

  private static long securePageCount(File fixture, Object secureConfig) throws Exception {
    if (secureConfig == null) {
      return 0;
    }
    Class<?> inspector = Class.forName("org.apache.tsfile.read.AuthenticatedTsFileInspector");
    Object report = inspector.getMethod("inspect", File.class, secureConfig.getClass()).invoke(null, fixture, secureConfig);
    return ((Number) report.getClass().getMethod("getPageCount").invoke(report)).longValue();
  }

  private static long chunkCount(TsFileSequenceReader reader) throws Exception {
    long result = 0;
    for (List<?> chunks : reader.readChunkMetadataInDevice(DEVICE).values()) {
      result = Math.max(result, chunks.size());
    }
    return result;
  }

  private static String aggregateDigest(String aggregation, String type, long count, Object value)
      throws Exception {
    MessageDigest digest = MessageDigest.getInstance("SHA-256");
    digest.update(aggregation.getBytes(StandardCharsets.US_ASCII));
    digest.update((byte) 0);
    digest.update(type.getBytes(StandardCharsets.US_ASCII));
    digest.update(ByteBuffer.allocate(Long.BYTES).putLong(count).array());
    digest.update((byte) (value == null ? 0 : 1));
    if (value != null) {
      digest.update(canonicalAggregateValue(value));
    }
    return hex(digest.digest());
  }

  private static byte[] canonicalAggregateValue(Object value) {
    if (value instanceof Integer) {
      return ByteBuffer.allocate(Integer.BYTES).putInt((Integer) value).array();
    }
    if (value instanceof Long) {
      return ByteBuffer.allocate(Long.BYTES).putLong((Long) value).array();
    }
    if (value instanceof Float) {
      return ByteBuffer.allocate(Integer.BYTES).putInt(Float.floatToRawIntBits((Float) value)).array();
    }
    if (value instanceof Double) {
      return ByteBuffer.allocate(Long.BYTES).putLong(Double.doubleToRawLongBits((Double) value)).array();
    }
    if (value instanceof Boolean) {
      return new byte[] {(byte) ((Boolean) value ? 1 : 0)};
    }
    if (value instanceof Binary) {
      return ((Binary) value).getValues();
    }
    if (value instanceof LocalDate) {
      return ByteBuffer.allocate(Integer.BYTES)
          .putInt(DateUtils.parseDateExpressionToInt((LocalDate) value))
          .array();
    }
    return value.toString().getBytes(StandardCharsets.UTF_8);
  }

  private static Map<String, String> baseResultValues(
      MatrixRow row, String sourceIdentity, String b0Identity) {
    Map<String, String> values = new LinkedHashMap<>();
    values.put("schema_version", RESULT_SCHEMA);
    values.put("source_identity", sourceIdentity);
    values.put("matrix_key", row.key());
    values.put("file_format", row.get("file_format"));
    values.put("file_variant", row.get("file_format"));
    values.put(
        "writer_identity", "B0_V4".equals(row.get("file_format")) ? b0Identity : sourceIdentity);
    values.put("reader_identity", sourceIdentity);
    values.put(
        "b0_reader_identity", "B0_V4".equals(row.get("file_format")) ? b0Identity : "NONE");
    for (String field :
        Arrays.asList(
            "encoding",
            "data_type",
            "distribution",
            "aligned",
            "page_count",
            "chunk_count",
            "scan_order",
            "null_density",
            "deletion_shape",
            "query_type",
            "aggregation_kind",
            "expected_execution_mode")) {
      values.put(field, row.get(field));
    }
    values.put("input_order", "ascending");
    return values;
  }

  private static void writeResultFailure(
      File rowFile,
      MatrixRow row,
      File evidence,
      String sourceIdentity,
      String b0Identity,
      File log,
      Throwable failure,
      long started)
      throws Exception {
    Map<String, String> values = baseResultValues(row, sourceIdentity, b0Identity);
    for (String field : RESULT_HEADER.split(",", -1)) {
      values.putIfAbsent(field, "");
    }
    values.put("oracle_execution_layer", "HARNESS_REFERENCE");
    values.put("publication_result", "NOT_PUBLISHED");
    values.put("secure_legacy_retry", "false");
    values.put("test_status", "FAIL");
    values.put("error_category", classify(failure));
    values.put("elapsed_time", Long.toString(System.nanoTime() - started));
    values.put("result_log", relative(evidence, log));
    values.put("result_log_sha256", sha256(log));
    atomicCsv(rowFile, RESULT_HEADER, values);
  }

  private static void writeB0Failure(
      File rowFile, MatrixRow row, String b0Identity, Throwable failure) throws Exception {
    Map<String, String> values = new LinkedHashMap<>();
    values.put("schema_version", B0_SCHEMA);
    values.put("matrix_key", row.key());
    values.put("writer_identity", b0Identity);
    values.put("reader_identity", b0Identity);
    for (String field : B0_HEADER.split(",", -1)) {
      values.putIfAbsent(field, "");
    }
    values.put("status", "FAIL:" + classify(failure));
    atomicCsv(rowFile, B0_HEADER, values);
  }

  private static File passLog(File evidence, MatrixRow row, Actual actual, Oracle oracle)
      throws Exception {
    File log = new File(evidence, "key-logs/" + row.key() + ".log");
    Files.createDirectories(log.getParentFile().toPath());
    Files.writeString(
        log.toPath(),
        "matrix_key="
            + row.key()
            + "\nstatus=PASS\nexpected_rows="
            + oracle.rowCount
            + "\nactual_rows="
            + actual.rowCount
            + "\nresult_digest="
            + actual.digest
            + "\nexecution_mode="
            + actual.executionMode
            + "\nfallback_reason="
            + actual.fallbackReason
            + "\n",
        StandardOpenOption.CREATE,
        StandardOpenOption.TRUNCATE_EXISTING);
    return log;
  }

  private static File appendFailureLog(File evidence, String key, Throwable failure)
      throws Exception {
    File log = new File(evidence, "key-logs/" + key + ".log");
    Files.createDirectories(log.getParentFile().toPath());
    StringWriter trace = new StringWriter();
    failure.printStackTrace(new PrintWriter(trace));
    Files.writeString(
        log.toPath(),
        "status=FAIL\nerror_category=" + classify(failure) + "\n" + trace + "\n",
        StandardOpenOption.CREATE,
        StandardOpenOption.APPEND);
    return log;
  }

  private static List<MatrixRow> readMatrix(File matrix) throws Exception {
    List<String> lines = Files.readAllLines(matrix.toPath(), StandardCharsets.UTF_8);
    if (lines.size() < 2) {
      throw new IllegalArgumentException("empty M6 matrix");
    }
    List<String> header = parseCsv(lines.get(0));
    List<MatrixRow> rows = new ArrayList<>();
    for (int index = 1; index < lines.size(); index++) {
      List<String> values = parseCsv(lines.get(index));
      if (values.size() != header.size()) {
        throw new IllegalArgumentException("malformed matrix CSV line " + (index + 1));
      }
      Map<String, String> row = new LinkedHashMap<>();
      for (int field = 0; field < header.size(); field++) {
        row.put(header.get(field), values.get(field));
      }
      if (!MATRIX_SCHEMA.equals(row.get("schema_version"))) {
        throw new IllegalArgumentException("unsupported matrix schema");
      }
      rows.add(new MatrixRow(row, index - 1));
    }
    if (rows.size() != 8_352) {
      throw new IllegalArgumentException("matrix must contain exactly 8352 rows");
    }
    return rows;
  }

  private static List<MatrixRow> selectedRows(
      List<MatrixRow> rows, int shardCount, int shardIndex, int smokePerVariant) {
    List<MatrixRow> shard = new ArrayList<>();
    Map<String, Integer> smokeCounts = new LinkedHashMap<>();
    for (MatrixRow row : rows) {
      if (row.index % shardCount != shardIndex) {
        continue;
      }
      if (smokePerVariant > 0) {
        int count = smokeCounts.getOrDefault(row.get("file_format"), 0);
        if (count >= smokePerVariant) {
          continue;
        }
        smokeCounts.put(row.get("file_format"), count + 1);
      }
      shard.add(row);
    }
    return shard;
  }

  private static boolean isPassRow(File file, String expectedHeader) {
    try {
      Map<String, String> row = singleCsvRow(file, expectedHeader);
      return "PASS".equals(row.getOrDefault("test_status", row.get("status")));
    } catch (Exception ignored) {
      return false;
    }
  }

  private static Map<String, String> singleCsvRow(File file, String expectedHeader)
      throws Exception {
    List<String> lines = Files.readAllLines(file.toPath(), StandardCharsets.UTF_8);
    if (lines.size() != 2 || !expectedHeader.equals(lines.get(0))) {
      throw new IllegalArgumentException("malformed single-row CSV: " + file);
    }
    List<String> header = parseCsv(lines.get(0));
    List<String> values = parseCsv(lines.get(1));
    if (header.size() != values.size()) {
      throw new IllegalArgumentException("CSV width mismatch: " + file);
    }
    Map<String, String> result = new LinkedHashMap<>();
    for (int index = 0; index < header.size(); index++) {
      result.put(header.get(index), values.get(index));
    }
    return result;
  }

  private static void atomicCsv(File file, String header, Map<String, String> values)
      throws Exception {
    Files.createDirectories(file.getParentFile().toPath());
    StringBuilder output = new StringBuilder(header).append('\n');
    String[] fields = header.split(",", -1);
    for (int index = 0; index < fields.length; index++) {
      if (index > 0) {
        output.append(',');
      }
      output.append(csv(values.getOrDefault(fields[index], "")));
    }
    output.append('\n');
    java.nio.file.Path temporary =
        Files.createTempFile(file.getParentFile().toPath(), file.getName(), ".tmp");
    Files.writeString(temporary, output, StandardOpenOption.TRUNCATE_EXISTING);
    try {
      Files.move(
          temporary,
          file.toPath(),
          StandardCopyOption.ATOMIC_MOVE,
          StandardCopyOption.REPLACE_EXISTING);
    } catch (AtomicMoveNotSupportedException ignored) {
      Files.move(temporary, file.toPath(), StandardCopyOption.REPLACE_EXISTING);
    }
  }

  private static void consolidate(
      File rowDirectory, File output, String header, List<MatrixRow> selected) throws Exception {
    StringBuilder merged = new StringBuilder(header).append('\n');
    for (MatrixRow row : selected) {
      File rowFile = new File(rowDirectory, row.key() + ".csv");
      if (!rowFile.isFile()) {
        continue;
      }
      List<String> lines = Files.readAllLines(rowFile.toPath(), StandardCharsets.UTF_8);
      if (lines.size() == 2 && header.equals(lines.get(0))) {
        merged.append(lines.get(1)).append('\n');
      }
    }
    Files.writeString(
        output.toPath(),
        merged,
        StandardOpenOption.CREATE,
        StandardOpenOption.TRUNCATE_EXISTING);
  }

  private static String shardName(String prefix) {
    return prefix
        + "-shard-"
        + nonNegativeInt("confidential.m6.shardIndex")
        + "-of-"
        + positiveInt("confidential.m6.shardCount")
        + ".csv";
  }

  private static List<String> parseCsv(String line) {
    List<String> result = new ArrayList<>();
    StringBuilder value = new StringBuilder();
    boolean quoted = false;
    for (int index = 0; index < line.length(); index++) {
      char item = line.charAt(index);
      if (item == '"') {
        if (quoted && index + 1 < line.length() && line.charAt(index + 1) == '"') {
          value.append('"');
          index++;
        } else {
          quoted = !quoted;
        }
      } else if (item == ',' && !quoted) {
        result.add(value.toString());
        value.setLength(0);
      } else {
        value.append(item);
      }
    }
    if (quoted) {
      throw new IllegalArgumentException("unterminated CSV quote");
    }
    result.add(value.toString());
    return result;
  }

  private static String csv(String value) {
    return '"' + value.replace("\"", "\"\"") + '"';
  }

  private static String relative(File root, File file) throws Exception {
    return root.toPath().toRealPath().relativize(file.toPath().toRealPath()).toString();
  }

  private static String sha256(File file) throws Exception {
    MessageDigest digest = MessageDigest.getInstance("SHA-256");
    try (java.io.InputStream input = Files.newInputStream(file.toPath())) {
      byte[] buffer = new byte[64 * 1024];
      int count;
      while ((count = input.read(buffer)) >= 0) {
        digest.update(buffer, 0, count);
      }
    }
    return hex(digest.digest());
  }

  private static String hex(byte[] bytes) {
    StringBuilder result = new StringBuilder(bytes.length * 2);
    for (byte value : bytes) {
      result.append(String.format(Locale.ROOT, "%02x", Byte.toUnsignedInt(value)));
    }
    return result.toString();
  }

  private static int fileVersion(File file) throws Exception {
    byte[] prefix = Files.readAllBytes(file.toPath());
    int offset = TSFileConfig.MAGIC_STRING.getBytes(TSFileConfig.STRING_CHARSET).length;
    return Byte.toUnsignedInt(prefix[offset]);
  }

  private static String classify(Throwable failure) {
    Throwable value = unwrap(failure);
    return value.getClass().getSimpleName().toUpperCase(Locale.ROOT);
  }

  private static Throwable unwrap(Throwable failure) {
    Throwable value = failure;
    while (value instanceof InvocationTargetException
        && ((InvocationTargetException) value).getTargetException() != null) {
      value = ((InvocationTargetException) value).getTargetException();
    }
    return value;
  }

  private static void requireSame(ReadResult expected, ReadResult actual, String label) {
    if (expected.rowCount != actual.rowCount || !expected.digest.equals(actual.digest)) {
      throw new AssertionError(
          label
              + " mismatch expected="
              + expected.rowCount
              + "/"
              + expected.digest
              + " actual="
              + actual.rowCount
              + "/"
              + actual.digest);
    }
  }

  private static String required(String name) {
    String value = System.getProperty(name, "").trim();
    if (value.isEmpty()) {
      throw new IllegalArgumentException("missing system property: " + name);
    }
    return value;
  }

  private static int positiveInt(String name) {
    int value = Integer.parseInt(required(name));
    if (value <= 0) {
      throw new IllegalArgumentException(name + " must be positive");
    }
    return value;
  }

  private static int nonNegativeInt(String name) {
    int value = Integer.parseInt(required(name));
    if (value < 0) {
      throw new IllegalArgumentException(name + " must be nonnegative");
    }
    return value;
  }

  private static final class MatrixRow {
    private final Map<String, String> values;
    private final int index;

    private MatrixRow(Map<String, String> values, int index) {
      this.values = values;
      this.index = index;
    }

    private String get(String name) {
      String value = values.get(name);
      if (value == null) {
        throw new IllegalArgumentException("matrix field is missing: " + name);
      }
      return value;
    }

    private String key() {
      return get("matrix_key");
    }
  }

  private static final class DataSet {
    private final long seed;
    private final List<DataRow> rows;
    private final String datasetSha256;

    private DataSet(long seed, List<DataRow> rows, String datasetSha256) {
      this.seed = seed;
      this.rows = rows;
      this.datasetSha256 = datasetSha256;
    }

    private static DataSet create(MatrixRow row) throws Exception {
      long seed = seed(row);
      int count;
      switch (row.get("layout")) {
        case "single_page":
          count = PAGE_POINTS;
          break;
        case "multi_page":
          count = PAGE_POINTS * 4;
          break;
        case "multi_chunk":
          count = PAGE_POINTS * 8;
          break;
        default:
          throw new IllegalArgumentException("unknown layout");
      }
      Random random = new Random(seed);
      List<DataRow> rows = new ArrayList<>(count);
      double nullDensity = Double.parseDouble(row.get("null_density"));
      long walk = Math.floorMod(seed, 10_000);
      for (int index = 0; index < count; index++) {
        boolean isNull = isNull(index, nullDensity, seed);
        Object value = value(row, index, random, walk);
        if (value instanceof WalkValue) {
          walk = ((WalkValue) value).next;
          value = walk;
        }
        rows.add(new DataRow(index, isNull ? null : value));
      }
      MessageDigest digest = MessageDigest.getInstance("SHA-256");
      TSDataType type = TSDataType.valueOf(row.get("data_type"));
      for (DataRow item : rows) {
        updateDigest(digest, item.timestamp, item.value, type);
      }
      return new DataSet(seed, Collections.unmodifiableList(rows), hex(digest.digest()));
    }

    private static long seed(MatrixRow row) throws Exception {
      MessageDigest digest = MessageDigest.getInstance("SHA-256");
      for (String field :
          Arrays.asList(
              "encoding",
              "data_type",
              "distribution",
              "aligned",
              "layout",
              "null_density",
              "result_shape")) {
        digest.update(row.get(field).getBytes(StandardCharsets.UTF_8));
        digest.update((byte) 0x1f);
      }
      return ByteBuffer.wrap(digest.digest()).getLong();
    }

    private static boolean isNull(int index, double density, long seed) {
      if (density <= 0) {
        return false;
      }
      if (density >= 1) {
        return true;
      }
      // Every partial-density fixture must contain both a real null and a real value, including
      // the 32-row single-page case. This prevents a high-density row from accidentally becoming
      // an all-null/schema-less fixture while preserving deterministic generation.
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
      int bucket = (int) Math.floorMod(mixed, 10_000);
      return bucket < (int) Math.round(density * 10_000);
    }

    private static Object value(MatrixRow row, int index, Random random, long walk) {
      TSDataType type = TSDataType.valueOf(row.get("data_type"));
      String distribution = row.get("distribution");
      switch (type) {
        case BOOLEAN:
          return "long_runs".equals(distribution) ? (index / 32) % 2 == 0 : (index / 2) % 2 == 0;
        case INT32:
          if ("pseudo_random".equals(distribution)) {
            return random.nextInt(20_000) - 10_000;
          }
          if ("short_runs".equals(distribution)) {
            return index / 2;
          }
          return index * 3 - 500;
        case DATE:
          return LocalDate.ofEpochDay(-10_000L + Math.floorMod(index * 97L, 20_000L));
        case INT64:
        case TIMESTAMP:
          if ("random_walk".equals(distribution)) {
            return new WalkValue(walk + random.nextInt(7) - 3);
          }
          if ("bit_packed_tail".equals(distribution)) {
            return (long) (index / 3) * 17 + (index % 3);
          }
          if ("long_runs".equals(distribution)) {
            return (long) index / 32;
          }
          return (long) index * 11 - 1_000;
        case FLOAT:
          if ("raw_floating_fallback".equals(distribution)) {
            int cents = Math.floorMod(index * 7919, 200_001) - 100_000;
            return cents / 100.0f;
          }
          return (random.nextInt(200_001) - 100_000) / 100.0f;
        case DOUBLE:
          if ("random_walk".equals(distribution)) {
            long cents = Math.multiplyExact(walk, 100L) + random.nextInt(101) - 50;
            return cents / 100.0d;
          }
          return index / 2.0 - 100.0;
        case TEXT:
        case STRING:
          int cardinality =
              "cardinality_4".equals(distribution)
                  ? 4
                  : ("cardinality_64".equals(distribution) ? 64 : Integer.MAX_VALUE);
          return cardinality == Integer.MAX_VALUE
              ? String.format(Locale.ROOT, "value-%08d", index)
              : String.format(Locale.ROOT, "value-%04d", index % cardinality);
        default:
          throw new IllegalArgumentException(type.toString());
      }
    }
  }

  private static final class WalkValue {
    private final long next;

    private WalkValue(long next) {
      this.next = next;
    }
  }

  private static final class DataRow {
    private final long timestamp;
    private final Object value;

    private DataRow(long timestamp, Object value) {
      this.timestamp = timestamp;
      this.value = value;
    }
  }

  private static final class Oracle {
    private final long rowCount;
    private final String digest;

    private Oracle(long rowCount, String digest) {
      this.rowCount = rowCount;
      this.digest = digest;
    }

    private static Oracle evaluate(MatrixRow row, DataSet data, List<TimeRange> deletions)
        throws Exception {
      List<DataRow> values = new ArrayList<>();
      for (DataRow item : data.rows) {
        if (item.value == null
            || isDeleted(item.timestamp, deletions)
            || !matches(row, data, item)) {
          continue;
        }
        values.add(item);
      }
      values.sort(
          "ascending".equals(row.get("scan_order"))
              ? Comparator.comparingLong(value -> value.timestamp)
              : Comparator.comparingLong((DataRow value) -> value.timestamp).reversed());
      long offset = Long.parseLong(row.get("offset"));
      long limit = Long.parseLong(row.get("limit"));
      int from = (int) Math.min(offset, values.size());
      int to = (int) Math.min(values.size(), Math.addExact(from, Math.min(limit, values.size() - from)));
      values = new ArrayList<>(values.subList(from, to));
      String aggregation = row.get("aggregation_kind");
      if ("NONE".equals(aggregation)) {
        ReadResult result = digestRows(values, TSDataType.valueOf(row.get("data_type")));
        return new Oracle(result.rowCount, result.digest);
      }
      Object aggregate = aggregate(aggregation, values, TSDataType.valueOf(row.get("data_type")));
      long nonNull = values.stream().filter(value -> value.value != null).count();
      return new Oracle(1, aggregateDigest(aggregation, row.get("data_type"), nonNull, aggregate));
    }

    private static boolean matches(MatrixRow row, DataSet data, DataRow item) {
      if ("empty_result".equals(row.get("result_shape"))) {
        return false;
      }
      String query = row.get("query_type");
      boolean time = matchesTime(row, data.rows.size(), item.timestamp);
      boolean value = matchesValue(row, data, item.value);
      if ("value_predicate".equals(query)) {
        return value;
      }
      if ("time_value_predicate".equals(query)) {
        return time && value;
      }
      if (Arrays.asList("point", "narrow", "time_1pct", "time_10pct", "time_50pct")
          .contains(query)) {
        return time;
      }
      if ("empty_result".equals(row.get("result_shape"))) {
        return false;
      }
      if ("tail_pack_or_run".equals(row.get("result_shape"))) {
        return item.timestamp >= data.rows.size() - 7;
      }
      return true;
    }

    private static boolean matchesTime(MatrixRow row, int count, long timestamp) {
      if ("empty_result".equals(row.get("result_shape"))) {
        return false;
      }
      if ("full_result".equals(row.get("result_shape"))) {
        return true;
      }
      int selected =
          Math.max(1, (int) Math.ceil(count * Double.parseDouble(row.get("selectivity"))));
      int start =
          "tail_pack_or_run".equals(row.get("result_shape"))
              ? count - selected
              : Math.max(0, (count - selected) / 2);
      return timestamp >= start && timestamp < start + selected;
    }

    @SuppressWarnings({"rawtypes", "unchecked"})
    private static boolean matchesValue(MatrixRow row, DataSet data, Object value) {
      if (value == null) {
        return false;
      }
      Object threshold = threshold(row, data, TSDataType.valueOf(row.get("data_type")));
      Object candidate = filterValue(value, TSDataType.valueOf(row.get("data_type")));
      if (candidate instanceof Binary) {
        return ((Binary) candidate).compareTo((Binary) threshold) >= 0;
      }
      return ((Comparable) candidate).compareTo(threshold) >= 0;
    }

    private static Object aggregate(String kind, List<DataRow> rows, TSDataType type) {
      List<Object> values = new ArrayList<>();
      for (DataRow row : rows) {
        if (row.value != null) {
          values.add(row.value);
        }
      }
      if ("COUNT".equals(kind)) {
        return (long) values.size();
      }
      if ("SUM".equals(kind) || "AVG".equals(kind)) {
        double sum = 0;
        for (Object value : values) {
          sum += numeric(value, type);
        }
        if ("SUM".equals(kind)) {
          return sum;
        }
        return values.isEmpty() ? null : sum / values.size();
      }
      if (values.isEmpty()) {
        return null;
      }
      Comparator<Object> comparator = (left, right) -> compare(left, right, type);
      return "MIN".equals(kind)
          ? values.stream().min(comparator).orElseThrow(IllegalStateException::new)
          : values.stream().max(comparator).orElseThrow(IllegalStateException::new);
    }

    private static double numeric(Object value, TSDataType type) {
      if (type == TSDataType.DATE) {
        return DateUtils.parseDateExpressionToInt((LocalDate) value);
      }
      return ((Number) value).doubleValue();
    }

    @SuppressWarnings({"rawtypes", "unchecked"})
    private static int compare(Object left, Object right, TSDataType type) {
      if (type == TSDataType.TEXT || type == TSDataType.STRING) {
        return left.toString().compareTo(right.toString());
      }
      return ((Comparable) left).compareTo(right);
    }
  }

  private static boolean isDeleted(long timestamp, List<TimeRange> ranges) {
    for (TimeRange range : ranges) {
      if (range.contains(timestamp)) {
        return true;
      }
    }
    return false;
  }

  private static final class ReadResult {
    private final long rowCount;
    private final String digest;

    private ReadResult(long rowCount, String digest) {
      this.rowCount = rowCount;
      this.digest = digest;
    }
  }

  private static final class Report {
    private final String mode;
    private final String readerMode;
    private final String fallbackReason;
    private final long selectedBytes;
    private final long availableBytes;
    private final long openedSegments;

    private Report(
        String mode,
        String readerMode,
        String fallbackReason,
        long selectedBytes,
        long availableBytes,
        long openedSegments) {
      this.mode = mode;
      this.readerMode = readerMode;
      this.fallbackReason = fallbackReason;
      this.selectedBytes = selectedBytes;
      this.availableBytes = availableBytes;
      this.openedSegments = openedSegments;
    }
  }

  private static final class Actual {
    private final long rowCount;
    private final String digest;
    private final String aggregationLayer;
    private final String executionMode;
    private final String readerReportMode;
    private final String fallbackReason;
    private final String selectiveBasis;
    private final long selectedCiphertextBytes;
    private final long availableCiphertextBytes;
    private final long openedSegmentCount;
    private final long pageCount;
    private final long chunkCount;

    private Actual(
        long rowCount,
        String digest,
        String aggregationLayer,
        Report report,
        long pageCount,
        long chunkCount) {
      this.rowCount = rowCount;
      this.digest = digest;
      this.aggregationLayer = aggregationLayer;
      executionMode = report.mode;
      readerReportMode = report.readerMode;
      fallbackReason = report.fallbackReason;
      selectiveBasis =
          report.mode.startsWith("AUTHENTICATED_SELECTIVE_")
              ? "DIRECT_ENCODED_COLUMN"
              : "NOT_APPLICABLE";
      selectedCiphertextBytes = report.selectedBytes;
      availableCiphertextBytes = report.availableBytes;
      openedSegmentCount = report.openedSegments;
      this.pageCount = pageCount;
      this.chunkCount = chunkCount;
    }

    private static Actual rows(
        ReadResult result, Report report, long pageCount, long chunkCount) {
      return new Actual(
          result.rowCount, result.digest, "NOT_APPLICABLE", report, pageCount, chunkCount);
    }

    private static Actual aggregate(
        String digest, String layer, Report report, long pageCount, long chunkCount) {
      return new Actual(1, digest, layer, report, pageCount, chunkCount);
    }
  }
}
