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

import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

public class M8SystemSchemaContractTest {

  private static final Set<String> REQUIRED =
      new HashSet<>(
          Arrays.asList(
              "schema_version",
              "variant",
              "run_id",
              "repetition",
              "source_identity",
              "B0_identity",
              "dataset",
              "dataset_seed",
              "dataset_sha256",
              "encoding",
              "data_type",
              "distribution",
              "aligned",
              "compressor",
              "input_order",
              "scan_order",
              "null_density",
              "deletion_shape",
              "query_type",
              "aggregation_kind",
              "aggregation_execution_layer",
              "projection",
              "selectivity",
              "offset",
              "limit",
              "concurrency",
              "cache_state",
              "expected_row_count",
              "actual_row_count",
              "result_digest",
              "execution_mode",
              "fallback_reason",
              "elapsed_time",
              "QPS",
              "median",
              "p95",
              "p99",
              "process_CPU_time",
              "allocated_bytes_per_query",
              "RSS",
              "live_heap",
              "old_gen",
              "direct_buffer_peak",
              "GC_count",
              "GC_time",
              "physical_bytes_read",
              "selected_ciphertext_bytes",
              "available_ciphertext_bytes",
              "opened_segment_count",
              "output_bytes",
              "output_rows",
              "encoded_plaintext_bytes",
              "total_file_bytes",
              "storage_amplification"));

  @Test
  public void testCanonicalSystemSchemaIsCompleteAndUnique() {
    String[] fields = M8SystemBenchmarkTest.systemCsvHeader().split(",", -1);
    Set<String> unique = new HashSet<>(Arrays.asList(fields));
    assertEquals("duplicate M8 system CSV column", fields.length, unique.size());
    assertTrue("missing canonical M8 system CSV columns", unique.containsAll(REQUIRED));
  }
}
