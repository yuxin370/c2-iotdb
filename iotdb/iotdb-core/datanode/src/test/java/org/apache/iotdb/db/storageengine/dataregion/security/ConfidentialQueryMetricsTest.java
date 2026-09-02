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

import org.junit.Test;

import java.util.Map;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

public class ConfidentialQueryMetricsTest {

  @Test
  public void testSnapshotSeparatesSecurityAndMaterializationCounters() {
    ConfidentialQueryMetrics metrics = new ConfidentialQueryMetrics("query-1");
    metrics.identify(17, ConfidentialQueryMetricsService.fingerprint(" SELECT  *\nFROM root.sg "));
    metrics.recordChunkSelection(4, 3);
    metrics.recordChunkRead("/data/root.sg/1.tsfile", 11);
    metrics.recordChunkRead("/data/root.sg/1.tsfile", 11);
    metrics.recordChunkRead("/data/root.sg/1.tsfile", 29);
    metrics.recordChunkCacheLookup();
    metrics.recordChunkCacheResult(true, 256);
    metrics.recordChunkCacheLookup();
    metrics.recordChunkCacheResult(false, 0);
    metrics.recordPageSelection(8, 5);
    metrics.recordPageReaderOpen();
    metrics.recordCryptoUnitSelection(8, 5);
    metrics.recordCiphertextPayloadRead(100);
    metrics.recordBytesRead(132);
    metrics.recordDirectoryAeadSuccess(20, 8, 20, 1, 11);
    metrics.recordDirectoryAeadCacheHit();
    metrics.recordPayloadAeadSuccess(80, 16, 80, 1, 60);
    metrics.recordAeadFailure(20, 8, 1, 11);
    metrics.recordOuterDecompression(40, 160, 11, true);
    metrics.recordOuterDecompression(60, 240, 20, false);
    metrics.recordResultRows(3);
    metrics.recordResultRows(4);
    metrics.recordOperatorMode("0:0:1", "Aggregation", "RLE", "DIRECT", "", 0, 0);
    metrics.recordOperatorMode(
        "0:0:2", "Filter", "TS_2DIFF", "SCALAR_FALLBACK", "unsupported encoding", 7, 56);

    Map<String, Object> snapshot =
        metrics.snapshot("run", "WHOLE_PAGE_AEAD", "PAGE", 1_000, "SUCCESS");

    assertEquals("CCDB-QUERY-TELEMETRY-4", snapshot.get("schema_version"));
    assertEquals(2, snapshot.get("unique_chunk_read_count"));
    assertEquals(1L, snapshot.get("duplicate_chunk_read_count"));
    assertEquals(100L, snapshot.get("ciphertext_payload_bytes_read"));
    assertEquals(2L, snapshot.get("chunk_cache_lookup_count"));
    assertEquals(1L, snapshot.get("chunk_cache_hit_count"));
    assertEquals(1L, snapshot.get("chunk_cache_miss_count"));
    assertEquals(256L, snapshot.get("chunk_cache_bytes_returned"));
    assertEquals(1L, snapshot.get("page_reader_open_count"));
    assertEquals(120L, snapshot.get("ciphertext_bytes_authenticated"));
    assertEquals(100L, snapshot.get("plaintext_bytes_decrypted"));
    assertEquals(2L, snapshot.get("aead_success_count"));
    assertEquals(1L, snapshot.get("aead_failure_count"));
    assertEquals(1L, snapshot.get("directory_aead_success_count"));
    assertEquals(1L, snapshot.get("directory_aead_cache_hit_count"));
    assertEquals(20L, snapshot.get("directory_plaintext_bytes_decrypted"));
    assertEquals(1L, snapshot.get("payload_aead_success_count"));
    assertEquals(80L, snapshot.get("payload_plaintext_bytes_decrypted"));
    assertEquals(1L, snapshot.get("eager_outer_decompression_count"));
    assertEquals(1L, snapshot.get("late_outer_decompression_count"));
    assertEquals(true, snapshot.get("compressed_domain_execution_enabled"));
    assertEquals(true, snapshot.get("late_decompression_enabled"));
    assertEquals(true, snapshot.get("hint_index_enabled"));
    assertEquals(7L, snapshot.get("result_row_count"));
    assertEquals(1L, snapshot.get("direct_operator_count"));
    assertEquals(1L, snapshot.get("scalar_fallback_count"));
    assertEquals(7L, snapshot.get("materialized_rows"));
    assertEquals(56L, snapshot.get("materialized_bytes"));
  }

  @Test
  public void testFingerprintNormalizesWhitespaceAndCase() {
    assertEquals(
        ConfidentialQueryMetricsService.fingerprint("SELECT * FROM root.sg"),
        ConfidentialQueryMetricsService.fingerprint("  select  *\nfrom ROOT.SG  "));
  }

  @Test
  public void testLifecycleWaitsForDataNodeFragmentsBeforeSnapshot() {
    ConfidentialQueryMetricsService.QueryLifecycle lifecycle =
        new ConfidentialQueryMetricsService.QueryLifecycle("query-2");
    lifecycle.dataNodeExecutionStarted();

    assertNull(
        lifecycle.queryExecutionCompleted("run", "WHOLE_PAGE_AEAD", "PAGE", 1_000, "SUCCESS"));
    lifecycle.telemetry().recordPageSelection(1, 1);

    Map<String, Object> snapshot = lifecycle.dataNodeExecutionCompleted();
    assertEquals(1L, snapshot.get("pages_selected"));
    assertNull(lifecycle.dataNodeExecutionCompleted());
  }

  @Test
  public void testLifecyclePublishesQueriesWithoutDataNodeFragments() {
    ConfidentialQueryMetricsService.QueryLifecycle lifecycle =
        new ConfidentialQueryMetricsService.QueryLifecycle("query-3");

    Map<String, Object> snapshot =
        lifecycle.queryExecutionCompleted("run", "PLAIN", "NONE", 2_000, "SUCCESS");
    assertEquals(2_000L, snapshot.get("server_execution_ns"));
  }
}
