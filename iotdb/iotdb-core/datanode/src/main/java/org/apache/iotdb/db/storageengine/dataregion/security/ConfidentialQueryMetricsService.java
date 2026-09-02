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

package org.apache.iotdb.db.storageengine.dataregion.security;

import com.google.gson.Gson;
import org.apache.tsfile.read.telemetry.QueryExecutionTelemetry;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;

/** Optional query-local telemetry registry and one-record-per-query JSONL sink. */
public final class ConfidentialQueryMetricsService {

  private static final String OUTPUT_ENV = "IOTDB_CONFIDENTIAL_QUERY_TELEMETRY_FILE";
  private static final String RUN_ID_ENV = "IOTDB_CONFIDENTIAL_BENCHMARK_RUN_ID";
  private static final String VARIANT_ENV = "IOTDB_CONFIDENTIAL_VARIANT";
  private static final String LAYOUT_ENV = "IOTDB_CONFIDENTIAL_LAYOUT";
  private static final Gson GSON = new Gson();
  private static final ConfidentialQueryMetricsService INSTANCE =
      new ConfidentialQueryMetricsService();

  private final Path outputPath;
  private final String runId;
  private final String variant;
  private final String layout;
  private final ConcurrentMap<String, QueryLifecycle> queries = new ConcurrentHashMap<>();

  private ConfidentialQueryMetricsService() {
    String configuredPath = System.getenv(OUTPUT_ENV);
    outputPath =
        configuredPath == null || configuredPath.trim().isEmpty()
            ? null
            : Paths.get(configuredPath).toAbsolutePath().normalize();
    runId = environmentOrEmpty(RUN_ID_ENV);
    variant = environmentOrEmpty(VARIANT_ENV);
    layout = environmentOrEmpty(LAYOUT_ENV);
  }

  public static ConfidentialQueryMetricsService getInstance() {
    return INSTANCE;
  }

  public boolean isEnabled() {
    return outputPath != null;
  }

  public QueryExecutionTelemetry telemetryFor(String queryId) {
    if (outputPath == null || queryId == null || queryId.isEmpty()) {
      return QueryExecutionTelemetry.NONE;
    }
    return queries.computeIfAbsent(queryId, QueryLifecycle::new).metrics;
  }

  public void register(String queryId, long sessionId, String sql) {
    if (outputPath == null || queryId == null || queryId.isEmpty()) {
      return;
    }
    queries
        .computeIfAbsent(queryId, QueryLifecycle::new)
        .metrics
        .identify(sessionId, fingerprint(sql));
  }

  public void dataNodeExecutionStarted(String queryId) {
    if (outputPath == null || queryId == null || queryId.isEmpty()) {
      return;
    }
    queries.computeIfAbsent(queryId, QueryLifecycle::new).dataNodeExecutionStarted();
  }

  public void dataNodeExecutionCompleted(String queryId) {
    if (outputPath == null || queryId == null || queryId.isEmpty()) {
      return;
    }
    QueryLifecycle lifecycle = queries.get(queryId);
    if (lifecycle != null) {
      publishIfReady(queryId, lifecycle, lifecycle.dataNodeExecutionCompleted());
    }
  }

  public void recordResultRows(String queryId, long rows) {
    if (outputPath == null || queryId == null || queryId.isEmpty()) {
      return;
    }
    QueryLifecycle lifecycle = queries.get(queryId);
    if (lifecycle != null) {
      lifecycle.metrics.recordResultRows(rows);
    }
  }

  public void complete(String queryId, long serverExecutionNanos, String status) {
    if (outputPath == null || queryId == null) {
      return;
    }
    QueryLifecycle lifecycle = queries.get(queryId);
    if (lifecycle == null) {
      return;
    }
    publishIfReady(
        queryId,
        lifecycle,
        lifecycle.queryExecutionCompleted(
            runId, variant, layout, serverExecutionNanos, status == null ? "" : status));
  }

  private void publishIfReady(
      String queryId, QueryLifecycle lifecycle, Map<String, Object> snapshot) {
    if (snapshot != null && queries.remove(queryId, lifecycle)) {
      append(GSON.toJson(snapshot));
    }
  }

  private synchronized void append(String json) {
    try {
      Path parent = outputPath.getParent();
      if (parent != null) {
        Files.createDirectories(parent);
      }
      Files.write(
          outputPath,
          (json + System.lineSeparator()).getBytes(StandardCharsets.UTF_8),
          StandardOpenOption.CREATE,
          StandardOpenOption.APPEND);
    } catch (IOException ignored) {
      // Experimental telemetry must never alter query semantics.
    }
  }

  static String fingerprint(String sql) {
    String normalized =
        sql == null ? "" : sql.trim().replaceAll("\\s+", " ").toLowerCase(Locale.ROOT);
    try {
      byte[] digest =
          MessageDigest.getInstance("SHA-256").digest(normalized.getBytes(StandardCharsets.UTF_8));
      StringBuilder result = new StringBuilder(digest.length * 2);
      for (byte value : digest) {
        result.append(String.format(Locale.ROOT, "%02x", value & 0xff));
      }
      return result.toString();
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }

  private static String environmentOrEmpty(String name) {
    String value = System.getenv(name);
    return value == null ? "" : value;
  }

  static final class QueryLifecycle {

    private final ConfidentialQueryMetrics metrics;
    private boolean dataNodeExecutionSeen;
    private boolean dataNodeExecutionComplete;
    private boolean queryExecutionComplete;
    private boolean published;
    private String runId;
    private String variant;
    private String layout;
    private long serverExecutionNanos;
    private String status;

    QueryLifecycle(String queryId) {
      metrics = new ConfidentialQueryMetrics(queryId);
    }

    QueryExecutionTelemetry telemetry() {
      return metrics;
    }

    synchronized void dataNodeExecutionStarted() {
      dataNodeExecutionSeen = true;
    }

    synchronized Map<String, Object> dataNodeExecutionCompleted() {
      dataNodeExecutionComplete = true;
      return snapshotIfReady();
    }

    synchronized Map<String, Object> queryExecutionCompleted(
        String runId, String variant, String layout, long serverExecutionNanos, String status) {
      queryExecutionComplete = true;
      this.runId = runId;
      this.variant = variant;
      this.layout = layout;
      this.serverExecutionNanos = serverExecutionNanos;
      this.status = status;
      return snapshotIfReady();
    }

    private Map<String, Object> snapshotIfReady() {
      if (published
          || !queryExecutionComplete
          || (dataNodeExecutionSeen && !dataNodeExecutionComplete)) {
        return null;
      }
      published = true;
      return metrics.snapshot(runId, variant, layout, serverExecutionNanos, status);
    }
  }
}
