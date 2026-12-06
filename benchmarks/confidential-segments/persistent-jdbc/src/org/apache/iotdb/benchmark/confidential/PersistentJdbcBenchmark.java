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

package org.apache.iotdb.benchmark.confidential;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.ResultSetMetaData;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.TreeSet;

/**
 * Persistent-connection benchmark client for paired, same-version IoTDB experiments.
 *
 * <p>The measured interval begins immediately before {@link Statement#execute(String)} and ends
 * after the complete result set has been consumed. JVM startup, connection establishment and JSON
 * loading are deliberately outside that interval. Server-side execution time is not currently
 * exposed by the DataNode JDBC path and is therefore reported as unavailable, never inferred from
 * client latency.
 */
public final class PersistentJdbcBenchmark {

  private static final Gson GSON = new GsonBuilder().setPrettyPrinting().create();
  private static final String FORMAL_PROTOCOL_ID = "formal_20_5_15_mean";
  private static final int FORMAL_WARMUPS = 5;
  private static final int FORMAL_MEASUREMENTS = 15;
  private static final int BOOTSTRAP_SAMPLES = 10_000;
  private static final int CORRECTNESS_PREVIEW_MAX_ROWS = 16;
  private static final int CORRECTNESS_PREVIEW_MAX_CHARACTERS = 16 * 1024;

  private PersistentJdbcBenchmark() {}

  public static void main(String[] args) throws Exception {
    Arguments arguments = Arguments.parse(args);
    JsonObject config = readJson(arguments.config);
    Path queryCatalog = Path.of(requiredString(config, "query_catalog"));
    List<Query> queries = loadQueries(queryCatalog, arguments.queryIds);
    List<Variant> variants = loadVariants(config, arguments.variantIds);
    String configuredReferenceId = requiredString(config, "reference_variant");
    String referenceId =
        variants.stream().anyMatch(variant -> variant.id.equals(configuredReferenceId))
            ? configuredReferenceId
            : variants.get(0).id;
    requireVariant(variants, referenceId);

    JsonObject measurement = config.getAsJsonObject("measurement");
    int warmups =
        arguments.warmups >= 0
            ? arguments.warmups
            : requiredInt(measurement, "warmups");
    int repetitions =
        arguments.measurements >= 0
            ? arguments.measurements
            : requiredInt(measurement, "measurements");
    long seed = requiredLong(measurement, "seed");
    String phase = optionalString(measurement, "phase", "validation");
    String protocolId = optionalString(measurement, "protocol_id", "unspecified");
    boolean formal = phase.equals("formal");
    if (warmups < 0 || repetitions <= 0) {
      throw new IllegalArgumentException("warmups must be >= 0 and measurements must be > 0");
    }
    if (formal
        && (!protocolId.equals(FORMAL_PROTOCOL_ID)
            || warmups != FORMAL_WARMUPS
            || repetitions != FORMAL_MEASUREMENTS)) {
      throw new IllegalArgumentException(
          "Formal runs require protocol_id="
              + FORMAL_PROTOCOL_ID
              + ", warmups="
              + FORMAL_WARMUPS
              + ", measurements="
              + FORMAL_MEASUREMENTS);
    }

    Files.createDirectories(arguments.outputDir);
    Path rawCsv = arguments.outputDir.resolve("measurements.csv");
    Path warmupCsv = arguments.outputDir.resolve("warmups.csv");
    Path correctnessCsv = arguments.outputDir.resolve("correctness.csv");
    Path summaryJson = arguments.outputDir.resolve("summary.json");
    for (Path output : List.of(rawCsv, warmupCsv, correctnessCsv, summaryJson)) {
      if (Files.exists(output)) {
        throw new IllegalArgumentException("Refusing to overwrite existing result: " + output);
      }
    }

    Class.forName("org.apache.iotdb.jdbc.IoTDBDriver");
    Map<String, Connection> connections = new LinkedHashMap<>();
    try {
      for (Variant variant : variants) {
        Connection connection =
            DriverManager.getConnection(variant.jdbcUrl, variant.username, variant.password);
        connections.put(variant.id, connection);
      }

      List<Correctness> correctness = verifyCorrectness(queries, variants, connections, referenceId);
      writeCorrectness(correctnessCsv, correctness);
      for (Correctness result : correctness) {
        if (!result.equal) {
          throw new IllegalStateException(
              "Correctness mismatch for "
                  + result.queryId
                  + " variant="
                  + result.variant
                  + "; see "
                  + correctnessCsv);
        }
      }

      List<Measurement> warmupMeasurements = new ArrayList<>();
      for (Query query : queries) {
        for (int warmup = 0; warmup < warmups; warmup++) {
          List<Variant> order = shuffledVariants(variants, seed, query.id, -warmup - 1L);
          for (int executionOrder = 0; executionOrder < order.size(); executionOrder++) {
            Variant variant = order.get(executionOrder);
            Execution execution = execute(connections.get(variant.id), query.sql);
            warmupMeasurements.add(
                new Measurement(
                    query.id,
                    query.fingerprint,
                    warmup,
                    executionOrder,
                    variant.id,
                    variant.layout,
                    execution.latencyNs,
                    execution.fetchNs,
                    execution.rowCount,
                    execution.sha256));
          }
        }
      }

      List<Measurement> measurements = new ArrayList<>();
      for (Query query : queries) {
        for (int pair = 0; pair < repetitions; pair++) {
          List<Variant> order = shuffledVariants(variants, seed, query.id, pair);
          for (int executionOrder = 0; executionOrder < order.size(); executionOrder++) {
            Variant variant = order.get(executionOrder);
            Execution execution = execute(connections.get(variant.id), query.sql);
            measurements.add(
                new Measurement(
                    query.id,
                    query.fingerprint,
                    pair,
                    executionOrder,
                    variant.id,
                    variant.layout,
                    execution.latencyNs,
                    execution.fetchNs,
                    execution.rowCount,
                    execution.sha256));
          }
        }
      }
      writeMeasurements(warmupCsv, warmupMeasurements);
      writeMeasurements(rawCsv, measurements);
      writeSummary(
          summaryJson,
          config,
          queries,
          variants,
          referenceId,
          protocolId,
          phase,
          warmups,
          repetitions,
          seed,
          warmupMeasurements,
          measurements);
      System.out.printf(
          Locale.ROOT,
          "PERSISTENT_JDBC_PASS queries=%d variants=%d repetitions=%d output=%s%n",
          queries.size(), variants.size(), repetitions, arguments.outputDir);
    } finally {
      SQLException closeFailure = null;
      for (Connection connection : connections.values()) {
        try {
          connection.close();
        } catch (SQLException e) {
          closeFailure = e;
        }
      }
      if (closeFailure != null) {
        throw closeFailure;
      }
    }
  }

  private static List<Correctness> verifyCorrectness(
      List<Query> queries,
      List<Variant> variants,
      Map<String, Connection> connections,
      String referenceId)
      throws SQLException {
    List<Correctness> results = new ArrayList<>();
    for (Query query : queries) {
      Map<String, Execution> executions = new LinkedHashMap<>();
      for (Variant variant : variants) {
        executions.put(variant.id, execute(connections.get(variant.id), query.sql));
      }
      Execution reference = executions.get(referenceId);
      for (Variant variant : variants) {
        Execution actual = executions.get(variant.id);
        boolean equal =
            actual.rowCount == reference.rowCount && actual.sha256.equals(reference.sha256);
        results.add(
            new Correctness(
                query.id,
                query.fingerprint,
                variant.id,
                actual.rowCount,
                actual.sha256,
                actual.resultPreviewBase64,
                referenceId,
                equal));
      }
    }
    return results;
  }

  private static Execution execute(Connection connection, String sql) throws SQLException {
    try (Statement statement = connection.createStatement()) {
      int timeout = Integer.getInteger("paper.query.timeout.seconds", 0);
      if (timeout > 0) {
        statement.setQueryTimeout(timeout);
      }
      long start = System.nanoTime();
      boolean hasResultSet = statement.execute(sql);
      long firstResponse = System.nanoTime();
      long rowCount = 0;
      MessageDigest digest = sha256();
      JsonObject preview = new JsonObject();
      JsonArray previewColumns = new JsonArray();
      JsonArray previewRows = new JsonArray();
      int previewCharacters = 0;
      boolean previewComplete = true;
      if (hasResultSet) {
        try (ResultSet resultSet = statement.getResultSet()) {
          ResultSetMetaData metadata = resultSet.getMetaData();
          int columns = metadata.getColumnCount();
          updateInt(digest, columns);
          for (int column = 1; column <= columns; column++) {
            String label = metadata.getColumnLabel(column);
            int type = metadata.getColumnType(column);
            updateString(digest, label);
            updateInt(digest, type);
            JsonObject previewColumn = new JsonObject();
            previewColumn.addProperty("label", label);
            previewColumn.addProperty("jdbc_type", type);
            previewColumns.add(previewColumn);
          }
          while (resultSet.next()) {
            rowCount++;
            JsonArray previewRow = new JsonArray();
            for (int column = 1; column <= columns; column++) {
              String value = resultSet.getString(column);
              if (value == null) {
                digest.update((byte) 0);
                previewRow.add((String) null);
              } else {
                digest.update((byte) 1);
                updateString(digest, value);
                previewCharacters = Math.addExact(previewCharacters, value.length());
                previewRow.add(value);
              }
            }
            if (rowCount <= CORRECTNESS_PREVIEW_MAX_ROWS
                && previewCharacters <= CORRECTNESS_PREVIEW_MAX_CHARACTERS) {
              previewRows.add(previewRow);
            } else {
              previewComplete = false;
            }
          }
        }
      } else {
        updateInt(digest, statement.getUpdateCount());
        preview.addProperty("update_count", statement.getUpdateCount());
      }
      long end = System.nanoTime();
      preview.addProperty("complete", previewComplete);
      preview.add("columns", previewColumns);
      preview.add("rows", previewRows);
      String previewBase64 =
          previewComplete
              ? Base64.getEncoder()
                  .encodeToString(GSON.toJson(preview).getBytes(StandardCharsets.UTF_8))
              : "";
      return new Execution(end - start, end - firstResponse, rowCount, hex(digest.digest()), previewBase64);
    }
  }

  private static List<Variant> shuffledVariants(
      List<Variant> variants, long seed, String queryId, long repetition) {
    List<Variant> result = new ArrayList<>(variants);
    long querySeed = seed ^ (((long) queryId.hashCode()) << 32);
    if (result.size() == 2) {
      // Use a balanced ABBA schedule. Adjacent java.util.Random seeds can produce the same first
      // nextInt(2), which previously kept one variant first for every repetition of a query.
      long phase = Math.floorMod(querySeed + repetition, 4L);
      if (phase == 1L || phase == 2L) {
        Collections.swap(result, 0, 1);
      }
      return result;
    }
    long mixedSeed = mix64(querySeed ^ mix64(repetition));
    Collections.shuffle(result, new Random(mixedSeed));
    return result;
  }

  private static long mix64(long value) {
    value = (value ^ (value >>> 30)) * 0xbf58476d1ce4e5b9L;
    value = (value ^ (value >>> 27)) * 0x94d049bb133111ebL;
    return value ^ (value >>> 31);
  }

  private static void writeCorrectness(Path path, List<Correctness> correctness)
      throws IOException {
    try (BufferedWriter writer = Files.newBufferedWriter(path, StandardCharsets.UTF_8)) {
      writer.write(
          "query_id,query_fingerprint,variant,row_count,result_sha256,result_preview_base64,"
              + "reference_variant,status\n");
      for (Correctness result : correctness) {
        writer.write(csv(result.queryId));
        writer.write(',');
        writer.write(result.queryFingerprint);
        writer.write(',');
        writer.write(csv(result.variant));
        writer.write(',');
        writer.write(Long.toString(result.rowCount));
        writer.write(',');
        writer.write(result.sha256);
        writer.write(',');
        writer.write(result.resultPreviewBase64);
        writer.write(',');
        writer.write(csv(result.referenceVariant));
        writer.write(',');
        writer.write(result.equal ? "PASS" : "FAIL");
        writer.write('\n');
      }
    }
  }

  private static void writeMeasurements(Path path, List<Measurement> measurements)
      throws IOException {
    try (BufferedWriter writer = Files.newBufferedWriter(path, StandardCharsets.UTF_8)) {
      writer.write(
          "query_id,query_fingerprint,pair_index,execution_order,variant,layout,client_latency_ns,"
              + "server_execution_time_ns,server_time_source,row_count,result_sha256,client_fetch_consume_ns\n");
      for (Measurement measurement : measurements) {
        writer.write(csv(measurement.queryId));
        writer.write(',');
        writer.write(measurement.queryFingerprint);
        writer.write(',');
        writer.write(Integer.toString(measurement.pairIndex));
        writer.write(',');
        writer.write(Integer.toString(measurement.executionOrder));
        writer.write(',');
        writer.write(csv(measurement.variant));
        writer.write(',');
        writer.write(csv(measurement.layout));
        writer.write(',');
        writer.write(Long.toString(measurement.clientLatencyNs));
        writer.write(',');
        writer.write(',');
        writer.write("UNAVAILABLE_NOT_EXPOSED_BY_JDBC");
        writer.write(',');
        writer.write(Long.toString(measurement.rowCount));
        writer.write(',');
        writer.write(measurement.sha256);
        writer.write(',');
        writer.write(Long.toString(measurement.fetchNs));
        writer.write('\n');
      }
    }
  }

  private static void writeSummary(
      Path path,
      JsonObject config,
      List<Query> queries,
      List<Variant> variants,
      String referenceId,
      String protocolId,
      String phase,
      int warmups,
      int repetitions,
      long seed,
      List<Measurement> warmupMeasurements,
      List<Measurement> measurements)
      throws IOException {
    boolean formal = phase.equals("formal");
    JsonObject root = new JsonObject();
    root.addProperty("schema_version", "CCDB-PERSISTENT-JDBC-3");
    root.addProperty("status", "PASS");
    root.addProperty("protocol_id", protocolId);
    root.addProperty("phase", phase);
    root.addProperty("reference_variant", referenceId);
    root.addProperty("total_runs", warmups + repetitions);
    root.addProperty("warmups", warmups);
    root.addProperty("measurements", repetitions);
    root.addProperty("latency_statistic", formal ? "arithmetic_mean" : "descriptive");
    root.addProperty("cache_condition", "warm");
    root.addProperty("consume_full_result", true);
    root.addProperty("seed", seed);
    root.addProperty("client_latency_boundary", "Statement.execute through full ResultSet consumption");
    root.addProperty("jvm_startup_included", false);
    root.addProperty("connection_startup_included", false);
    root.addProperty("server_execution_time_status", "UNAVAILABLE_NOT_EXPOSED_BY_JDBC");
    root.addProperty("server_operator_telemetry_status", "UNAVAILABLE_NOT_EXPOSED_BY_JDBC");
    root.addProperty(
        "statistics_status",
        formal
            ? "FORMAL_ARITHMETIC_MEAN"
            : repetitions < 10 ? "DIAGNOSTIC_ONLY" : "NON_FORMAL_DESCRIPTIVE");
    root.addProperty(
        "bootstrap_95_ci_status",
        formal
            ? "NOT_USED_BY_FORMAL_PROTOCOL"
            : repetitions < 10 ? "NOT_REPORTED_INSUFFICIENT_SAMPLE" : "REPORTED");
    root.add("source_config", redactedConfig(config));

    JsonArray querySummaries = new JsonArray();
    for (Query query : queries) {
      Map<String, Map<Integer, Long>> latencyByVariantAndPair = new HashMap<>();
      for (Variant variant : variants) {
        latencyByVariantAndPair.put(variant.id, new HashMap<>());
      }
      for (Measurement measurement : measurements) {
        if (measurement.queryId.equals(query.id)) {
          latencyByVariantAndPair
              .get(measurement.variant)
              .put(measurement.pairIndex, measurement.clientLatencyNs);
        }
      }

      JsonObject queryObject = new JsonObject();
      queryObject.addProperty("query_id", query.id);
      queryObject.addProperty("query_fingerprint", query.fingerprint);
      JsonArray variantSummaries = new JsonArray();
      for (Variant variant : variants) {
        List<Long> latencies =
            new ArrayList<>(latencyByVariantAndPair.get(variant.id).values());
        if (latencies.size() != repetitions) {
          throw new IllegalStateException(
              "Expected "
                  + repetitions
                  + " measured samples for "
                  + query.id
                  + " variant="
                  + variant.id
                  + ", got "
                  + latencies.size());
        }
        long warmupCount =
            warmupMeasurements.stream()
                .filter(
                    measurement ->
                        measurement.queryId.equals(query.id)
                            && measurement.variant.equals(variant.id))
                .count();
        if (warmupCount != warmups) {
          throw new IllegalStateException(
              "Expected "
                  + warmups
                  + " warm-up samples for "
                  + query.id
                  + " variant="
                  + variant.id
                  + ", got "
                  + warmupCount);
        }
        latencies.sort(Comparator.naturalOrder());
        JsonObject variantObject = new JsonObject();
        variantObject.addProperty("variant", variant.id);
        variantObject.addProperty("layout", variant.layout);
        variantObject.addProperty("warmup_sample_count", warmupCount);
        variantObject.addProperty("sample_count", latencies.size());
        variantObject.addProperty("mean_client_latency_ns", mean(latencies));
        variantObject.addProperty("client_latency_cv", coefficientOfVariation(latencies));
        if (!formal) {
          variantObject.addProperty("median_client_latency_ns", percentile(latencies, 0.5));
          variantObject.addProperty("p95_client_latency_ns", percentile(latencies, 0.95));
        }

        List<Double> ratios = new ArrayList<>();
        Map<Integer, Long> referenceLatencies = latencyByVariantAndPair.get(referenceId);
        for (int pair = 0; pair < repetitions; pair++) {
          Long actual = latencyByVariantAndPair.get(variant.id).get(pair);
          Long reference = referenceLatencies.get(pair);
          if (actual == null || reference == null) {
            throw new IllegalStateException("Missing paired measurement for " + query.id);
          }
          ratios.add(actual.doubleValue() / reference.doubleValue());
        }
        if (formal) {
          List<Long> referenceLatencyValues =
              new ArrayList<>(latencyByVariantAndPair.get(referenceId).values());
          variantObject.addProperty(
              "mean_latency_ratio_to_reference", mean(latencies) / mean(referenceLatencyValues));
        } else {
          variantObject.addProperty(
              "median_paired_latency_ratio_to_reference", medianDouble(ratios));
        }
        if (!formal && repetitions >= 10) {
          BootstrapInterval interval =
              bootstrapMedian(ratios, seed ^ query.id.hashCode() ^ variant.id.hashCode());
          variantObject.addProperty("paired_ratio_bootstrap_95_ci_low", interval.low);
          variantObject.addProperty("paired_ratio_bootstrap_95_ci_high", interval.high);
        }
        variantSummaries.add(variantObject);
      }
      queryObject.add("variants", variantSummaries);
      querySummaries.add(queryObject);
    }
    root.add("queries", querySummaries);
    Files.writeString(path, GSON.toJson(root) + System.lineSeparator(), StandardCharsets.UTF_8);
  }

  private static BootstrapInterval bootstrapMedian(List<Double> values, long seed) {
    if (values.isEmpty()) {
      return new BootstrapInterval(Double.NaN, Double.NaN);
    }
    Random random = new Random(seed);
    List<Double> samples = new ArrayList<>(BOOTSTRAP_SAMPLES);
    List<Double> draw = new ArrayList<>(values.size());
    for (int sample = 0; sample < BOOTSTRAP_SAMPLES; sample++) {
      draw.clear();
      for (int index = 0; index < values.size(); index++) {
        draw.add(values.get(random.nextInt(values.size())));
      }
      samples.add(medianDouble(draw));
    }
    samples.sort(Comparator.naturalOrder());
    return new BootstrapInterval(percentileDouble(samples, 0.025), percentileDouble(samples, 0.975));
  }

  private static double mean(List<Long> values) {
    double total = 0;
    for (long value : values) {
      total += value;
    }
    return total / values.size();
  }

  private static double coefficientOfVariation(List<Long> values) {
    if (values.size() < 2) {
      return 0;
    }
    double mean = mean(values);
    double squared = 0;
    for (long value : values) {
      double delta = value - mean;
      squared += delta * delta;
    }
    return Math.sqrt(squared / (values.size() - 1)) / mean;
  }

  private static double percentile(List<Long> sorted, double quantile) {
    if (sorted.isEmpty()) {
      return Double.NaN;
    }
    double position = quantile * (sorted.size() - 1);
    int lower = (int) Math.floor(position);
    int upper = (int) Math.ceil(position);
    if (lower == upper) {
      return sorted.get(lower);
    }
    double fraction = position - lower;
    return sorted.get(lower) + fraction * (sorted.get(upper) - sorted.get(lower));
  }

  private static double percentileDouble(List<Double> sorted, double quantile) {
    if (sorted.isEmpty()) {
      return Double.NaN;
    }
    double position = quantile * (sorted.size() - 1);
    int lower = (int) Math.floor(position);
    int upper = (int) Math.ceil(position);
    if (lower == upper) {
      return sorted.get(lower);
    }
    double fraction = position - lower;
    return sorted.get(lower) + fraction * (sorted.get(upper) - sorted.get(lower));
  }

  private static double medianDouble(List<Double> values) {
    List<Double> sorted = new ArrayList<>(values);
    sorted.sort(Comparator.naturalOrder());
    return percentileDouble(sorted, 0.5);
  }

  private static List<Query> loadQueries(Path path, Set<String> selected) throws IOException {
    JsonObject catalog = readJson(path);
    Map<String, Query> byId = new LinkedHashMap<>();
    addQueries(byId, catalog.getAsJsonArray("real_queries"));
    addQueries(byId, catalog.getAsJsonArray("synthetic_queries"));
    if (selected.isEmpty()) {
      return new ArrayList<>(byId.values());
    }
    List<Query> result = new ArrayList<>();
    for (String id : selected) {
      Query query = byId.get(id);
      if (query == null) {
        throw new IllegalArgumentException("Unknown query id: " + id);
      }
      result.add(query);
    }
    return result;
  }

  private static void addQueries(Map<String, Query> target, JsonArray array) {
    for (JsonElement element : array) {
      JsonObject object = element.getAsJsonObject();
      Query query = new Query(requiredString(object, "id"), requiredString(object, "sql"));
      if (target.put(query.id, query) != null) {
        throw new IllegalArgumentException("Duplicate query id: " + query.id);
      }
    }
  }

  private static List<Variant> loadVariants(JsonObject config, Set<String> selected) {
    List<Variant> result = new ArrayList<>();
    Set<String> ids = new TreeSet<>();
    for (JsonElement element : config.getAsJsonArray("variants")) {
      JsonObject object = element.getAsJsonObject();
      Variant variant =
          new Variant(
              requiredString(object, "id"),
              requiredString(object, "layout"),
              requiredString(object, "jdbc_url"),
              requiredString(object, "username"),
              requiredString(object, "password"));
      if (!ids.add(variant.id)) {
        throw new IllegalArgumentException("Duplicate variant id: " + variant.id);
      }
      if (selected.isEmpty() || selected.contains(variant.id)) {
        result.add(variant);
      }
    }
    if (!selected.isEmpty()) {
      Set<String> missing = new TreeSet<>(selected);
      for (Variant variant : result) {
        missing.remove(variant.id);
      }
      if (!missing.isEmpty()) {
        throw new IllegalArgumentException("Unknown variant ids: " + missing);
      }
    }
    if (result.isEmpty()) {
      throw new IllegalArgumentException("At least one variant is required");
    }
    return result;
  }

  private static void requireVariant(List<Variant> variants, String referenceId) {
    for (Variant variant : variants) {
      if (variant.id.equals(referenceId)) {
        return;
      }
    }
    throw new IllegalArgumentException("Reference variant not found: " + referenceId);
  }

  private static JsonObject readJson(Path path) throws IOException {
    return JsonParser.parseString(Files.readString(path, StandardCharsets.UTF_8)).getAsJsonObject();
  }

  private static JsonObject redactedConfig(JsonObject config) {
    JsonObject redacted = config.deepCopy();
    for (JsonElement element : redacted.getAsJsonArray("variants")) {
      JsonObject variant = element.getAsJsonObject();
      if (variant.has("password")) {
        variant.addProperty("password", "<redacted>");
      }
    }
    return redacted;
  }

  private static String requiredString(JsonObject object, String name) {
    JsonElement value = object.get(name);
    if (value == null || !value.isJsonPrimitive()) {
      throw new IllegalArgumentException("Missing string field: " + name);
    }
    return value.getAsString();
  }

  private static String optionalString(JsonObject object, String name, String defaultValue) {
    JsonElement value = object.get(name);
    return value == null ? defaultValue : value.getAsString();
  }

  private static int requiredInt(JsonObject object, String name) {
    JsonElement value = object.get(name);
    if (value == null || !value.isJsonPrimitive()) {
      throw new IllegalArgumentException("Missing integer field: " + name);
    }
    return value.getAsInt();
  }

  private static long requiredLong(JsonObject object, String name) {
    JsonElement value = object.get(name);
    if (value == null || !value.isJsonPrimitive()) {
      throw new IllegalArgumentException("Missing long field: " + name);
    }
    return value.getAsLong();
  }

  private static MessageDigest sha256() {
    try {
      return MessageDigest.getInstance("SHA-256");
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }

  private static String queryFingerprint(String sql) {
    String normalized = sql.trim().replaceAll("\\s+", " ").toLowerCase(Locale.ROOT);
    MessageDigest digest = sha256();
    digest.update(normalized.getBytes(StandardCharsets.UTF_8));
    return hex(digest.digest());
  }

  private static void updateString(MessageDigest digest, String value) {
    byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
    updateInt(digest, bytes.length);
    digest.update(bytes);
  }

  private static void updateInt(MessageDigest digest, int value) {
    digest.update(ByteBuffer.allocate(Integer.BYTES).putInt(value).array());
  }

  private static String hex(byte[] bytes) {
    StringBuilder builder = new StringBuilder(bytes.length * 2);
    for (byte value : bytes) {
      builder.append(String.format(Locale.ROOT, "%02x", value & 0xff));
    }
    return builder.toString();
  }

  private static String csv(String value) {
    if (value.indexOf(',') < 0 && value.indexOf('"') < 0 && value.indexOf('\n') < 0) {
      return value;
    }
    return '"' + value.replace("\"", "\"\"") + '"';
  }

  private static final class Arguments {
    private final Path config;
    private final Path outputDir;
    private final Set<String> queryIds;
    private final Set<String> variantIds;
    private final int warmups;
    private final int measurements;

    private Arguments(
        Path config,
        Path outputDir,
        Set<String> queryIds,
        Set<String> variantIds,
        int warmups,
        int measurements) {
      this.config = config;
      this.outputDir = outputDir;
      this.queryIds = queryIds;
      this.variantIds = variantIds;
      this.warmups = warmups;
      this.measurements = measurements;
    }

    private static Arguments parse(String[] args) {
      Path config = null;
      Path output = null;
      Set<String> queryIds = new TreeSet<>();
      Set<String> variantIds = new TreeSet<>();
      int warmups = -1;
      int measurements = -1;
      for (int index = 0; index < args.length; index++) {
        String argument = args[index];
        switch (argument) {
          case "--config":
            config = Path.of(requireValue(args, ++index, argument)).toAbsolutePath().normalize();
            break;
          case "--output-dir":
            output = Path.of(requireValue(args, ++index, argument)).toAbsolutePath().normalize();
            break;
          case "--queries":
            for (String id : requireValue(args, ++index, argument).split(",")) {
              if (!id.isBlank()) {
                queryIds.add(id.trim());
              }
            }
            break;
          case "--variants":
            for (String id : requireValue(args, ++index, argument).split(",")) {
              if (!id.isBlank()) {
                variantIds.add(id.trim());
              }
            }
            break;
          case "--warmups":
            warmups = Integer.parseInt(requireValue(args, ++index, argument));
            break;
          case "--measurements":
            measurements = Integer.parseInt(requireValue(args, ++index, argument));
            break;
          default:
            throw new IllegalArgumentException("Unknown argument: " + argument);
        }
      }
      if (config == null || output == null) {
        throw new IllegalArgumentException(
            "Usage: PersistentJdbcBenchmark --config FILE --output-dir DIR "
                + "[--queries Q1,Q2] [--variants PLAIN_COMPRESSED] "
                + "[--warmups N] [--measurements N]");
      }
      return new Arguments(config, output, queryIds, variantIds, warmups, measurements);
    }

    private static String requireValue(String[] args, int index, String option) {
      if (index >= args.length) {
        throw new IllegalArgumentException("Missing value for " + option);
      }
      return args[index];
    }
  }

  private static final class Query {
    private final String id;
    private final String sql;
    private final String fingerprint;

    private Query(String id, String sql) {
      this.id = id;
      this.sql = sql;
      this.fingerprint = queryFingerprint(sql);
    }
  }

  private static final class Variant {
    private final String id;
    private final String layout;
    private final String jdbcUrl;
    private final String username;
    private final String password;

    private Variant(String id, String layout, String jdbcUrl, String username, String password) {
      this.id = id;
      this.layout = layout;
      this.jdbcUrl = jdbcUrl;
      this.username = username;
      this.password = password;
    }
  }

  private static final class Execution {
    private final long latencyNs;
    private final long fetchNs;
    private final long rowCount;
    private final String sha256;
    private final String resultPreviewBase64;

    private Execution(
        long latencyNs, long fetchNs, long rowCount, String sha256, String resultPreviewBase64) {
      this.latencyNs = latencyNs;
      this.fetchNs = fetchNs;
      this.rowCount = rowCount;
      this.sha256 = sha256;
      this.resultPreviewBase64 = resultPreviewBase64;
    }
  }

  private static final class Measurement {
    private final String queryId;
    private final String queryFingerprint;
    private final int pairIndex;
    private final int executionOrder;
    private final String variant;
    private final String layout;
    private final long clientLatencyNs;
    private final long fetchNs;
    private final long rowCount;
    private final String sha256;

    private Measurement(
        String queryId,
        String queryFingerprint,
        int pairIndex,
        int executionOrder,
        String variant,
        String layout,
        long clientLatencyNs,
        long fetchNs,
        long rowCount,
        String sha256) {
      this.queryId = queryId;
      this.queryFingerprint = queryFingerprint;
      this.pairIndex = pairIndex;
      this.executionOrder = executionOrder;
      this.variant = variant;
      this.layout = layout;
      this.clientLatencyNs = clientLatencyNs;
      this.fetchNs = fetchNs;
      this.rowCount = rowCount;
      this.sha256 = sha256;
    }
  }

  private static final class Correctness {
    private final String queryId;
    private final String queryFingerprint;
    private final String variant;
    private final long rowCount;
    private final String sha256;
    private final String resultPreviewBase64;
    private final String referenceVariant;
    private final boolean equal;

    private Correctness(
        String queryId,
        String queryFingerprint,
        String variant,
        long rowCount,
        String sha256,
        String resultPreviewBase64,
        String referenceVariant,
        boolean equal) {
      this.queryId = queryId;
      this.queryFingerprint = queryFingerprint;
      this.variant = variant;
      this.rowCount = rowCount;
      this.sha256 = sha256;
      this.resultPreviewBase64 = resultPreviewBase64;
      this.referenceVariant = referenceVariant;
      this.equal = equal;
    }
  }

  private static final class BootstrapInterval {
    private final double low;
    private final double high;

    private BootstrapInterval(double low, double high) {
      this.low = low;
      this.high = high;
    }
  }
}
