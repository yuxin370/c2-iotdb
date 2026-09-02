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

import org.junit.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class M8SystemTelemetryContractTest {

  private static final String PROPERTY_PREFIX = "confidential.m8.";

  @Test
  public void testReportTelemetryIsConsistentForColdWarmAndFeatureOffRows() throws Exception {
    Path cacheEvictor = Files.createTempFile("m8-cache-evict-contract-", ".sh");
    Files.writeString(cacheEvictor, "#!/bin/sh\nexit 0\n", StandardCharsets.UTF_8);
    assertTrue(cacheEvictor.toFile().setExecutable(true));
    try {
      assertRows("BSEG_ALL", "cold_cache", cacheEvictor, true);
      assertRows("BSEG_ALL", "warm_cache", cacheEvictor, true);
      assertRows("SECURE", "warm_cache", cacheEvictor, true);
      assertRows("BOFF", "warm_cache", cacheEvictor, false);
    } finally {
      Files.deleteIfExists(cacheEvictor);
    }
  }

  private static void assertRows(
      String variant, String cacheMode, Path cacheEvictor, boolean authenticated) throws Exception {
    Path output = Files.createTempFile("m8-telemetry-contract-", ".csv");
    Map<String, String> previous = new HashMap<>();
    try {
      setProperty(previous, "benchmark.enabled", "true");
      setProperty(previous, "variant", variant);
      setProperty(previous, "profile", "smoke");
      setProperty(previous, "phase", "all");
      setProperty(previous, "values", "256");
      setProperty(previous, "queriesPerWorker", "1");
      setProperty(previous, "warmupQueriesPerWorker", "1");
      setProperty(previous, "cacheMode", cacheMode);
      setProperty(previous, "cacheEvictExecutable", cacheEvictor.toString());
      setProperty(previous, "commit", "telemetry-contract");
      setProperty(previous, "output", output.toString());

      new M8SystemBenchmarkTest().runConfiguredVariant();

      List<String> lines = Files.readAllLines(output, StandardCharsets.UTF_8);
      assertTrue("M8 telemetry contract produced no rows", lines.size() > 1);
      String[] header = lines.get(0).split(",", -1);
      Map<String, Integer> columns = columns(header);
      for (int line = 1; line < lines.size(); line++) {
        String[] row = lines.get(line).split(",", -1);
        assertEquals("M8 telemetry row width", header.length, row.length);
        assertEquals(variant, value(row, columns, "variant"));
        assertEquals(cacheMode, value(row, columns, "cache_mode"));
        boolean pagination = "offset_10_limit_100".equals(value(row, columns, "workload"));
        if (pagination) {
          assertEquals("1.000000", value(row, columns, "selectivity"));
          assertEquals("100", value(row, columns, "actual_rows"));
        }

        long selected = longValue(row, columns, "selected_ciphertext_bytes");
        long available = longValue(row, columns, "available_ciphertext_bytes");
        long opened = longValue(row, columns, "opened_segment_count");
        long authenticatedOpened = longValue(row, columns, "authenticated_bytes_opened");
        assertEquals(opened, longValue(row, columns, "segments_opened"));
        assertEquals(opened, longValue(row, columns, "opened_segments"));

        String mode = value(row, columns, "execution_mode");
        String reason = value(row, columns, "fallback_reason");
        if (!authenticated) {
          assertEquals("FEATURE_OFF_V4", mode);
          assertEquals("NONE", reason);
          assertEquals(0, selected);
          assertEquals(0, available);
          assertEquals(0, opened);
          assertEquals(0, authenticatedOpened);
          continue;
        }

        assertTrue(mode.startsWith("AUTHENTICATED_"));
        assertTrue("selected ciphertext must be available", selected <= available);
        if ("AUTHENTICATED_WHOLE_PAGE_FALLBACK".equals(mode)) {
          assertFalse("fallback reason is required", "NONE".equals(reason));
          assertEquals("fallback selection must not scan for telemetry", 0, selected);
          assertEquals("fallback availability must not scan for telemetry", 0, available);
          assertEquals("fallback segment count must not scan for telemetry", 0, opened);
          assertEquals(
              "fallback byte count is unavailable before execution", 0, authenticatedOpened);
        } else if ("AUTHENTICATED_ENCODED_PARTIAL_FALLBACK".equals(mode)) {
          assertFalse("partial fallback reason is required", "NONE".equals(reason));
          assertEquals("encoded hand-off has no selective byte count", 0, selected);
          assertTrue("encoded hand-off records page availability", available > 0);
          assertEquals("encoded hand-off has no selected segment count", 0, opened);
          assertTrue("encoded hand-off authenticates its page", authenticatedOpened > 0);
        } else {
          assertEquals("NONE", reason);
          assertTrue("authenticated available ciphertext", available > 0);
          assertTrue(
              "physical authenticated reads cover selected frames",
              authenticatedOpened >= selected);
          assertTrue("selected ciphertext must open a segment", selected == 0 || opened > 0);
          if (pagination) {
            assertEquals("AUTHENTICATED_SELECTIVE_DIRECT", mode);
          }
        }
      }
    } finally {
      restoreProperties(previous);
      Files.deleteIfExists(output);
    }
  }

  private static Map<String, Integer> columns(String[] header) {
    Map<String, Integer> result = new HashMap<>();
    for (int index = 0; index < header.length; index++) {
      result.put(header[index], index);
    }
    return result;
  }

  private static String value(String[] row, Map<String, Integer> columns, String name) {
    Integer index = columns.get(name);
    if (index == null) {
      throw new AssertionError("Missing M8 telemetry column: " + name);
    }
    return row[index];
  }

  private static long longValue(String[] row, Map<String, Integer> columns, String name) {
    return Long.parseLong(value(row, columns, name));
  }

  private static void setProperty(Map<String, String> previous, String suffix, String value) {
    String name = PROPERTY_PREFIX + suffix;
    previous.put(name, System.getProperty(name));
    System.setProperty(name, value);
  }

  private static void restoreProperties(Map<String, String> previous) {
    for (Map.Entry<String, String> entry : previous.entrySet()) {
      if (entry.getValue() == null) {
        System.clearProperty(entry.getKey());
      } else {
        System.setProperty(entry.getKey(), entry.getValue());
      }
    }
  }
}
