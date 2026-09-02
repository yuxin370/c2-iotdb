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

import org.apache.tsfile.read.CompressedDomainReadConfig;
import org.apache.tsfile.read.telemetry.QueryExecutionTelemetry;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.LongAdder;

/** Thread-safe counters shared by every fragment of one query on this DataNode. */
public final class ConfidentialQueryMetrics implements QueryExecutionTelemetry {

  private final String serverQueryId;
  private volatile long clientSessionId = -1;
  private volatile String queryFingerprint = "";

  private final LongAdder chunksConsidered = new LongAdder();
  private final LongAdder chunksSelected = new LongAdder();
  private final Set<ChunkReadIdentity> uniqueChunkReads = ConcurrentHashMap.newKeySet();
  private final LongAdder duplicateChunkReadCount = new LongAdder();
  private final LongAdder chunkCacheLookupCount = new LongAdder();
  private final LongAdder chunkCacheHitCount = new LongAdder();
  private final LongAdder chunkCacheMissCount = new LongAdder();
  private final LongAdder chunkCacheBytesReturned = new LongAdder();
  private final LongAdder pagesConsidered = new LongAdder();
  private final LongAdder pagesSelected = new LongAdder();
  private final LongAdder pageReaderOpenCount = new LongAdder();
  private final LongAdder cryptoUnitsConsidered = new LongAdder();
  private final LongAdder cryptoUnitsSelected = new LongAdder();
  private final LongAdder segmentsConsidered = new LongAdder();
  private final LongAdder segmentsSelected = new LongAdder();
  private final LongAdder ciphertextPayloadBytesRead = new LongAdder();
  private final LongAdder bytesRead = new LongAdder();
  private final LongAdder ciphertextBytesAuthenticated = new LongAdder();
  private final LongAdder aadBytesAuthenticated = new LongAdder();
  private final LongAdder plaintextBytesDecrypted = new LongAdder();
  private final LongAdder authenticationTagCount = new LongAdder();
  private final LongAdder aeadSuccessCount = new LongAdder();
  private final LongAdder aeadFailureCount = new LongAdder();
  private final LongAdder outerCompressedBytes = new LongAdder();
  private final LongAdder outerDecompressedBytes = new LongAdder();
  private final LongAdder lightweightDecodedBytes = new LongAdder();
  private final LongAdder compColumnBytes = new LongAdder();
  private final LongAdder authenticatedIndexLookupNanos = new LongAdder();
  private final LongAdder authenticatedIndexLookupCount = new LongAdder();
  private final LongAdder indexAuthenticationSuccessCount = new LongAdder();
  private final LongAdder indexAuthenticationFailureCount = new LongAdder();
  private final LongAdder directoryAeadSuccessCount = new LongAdder();
  private final LongAdder directoryAeadFailureCount = new LongAdder();
  private final LongAdder directoryAeadCacheHitCount = new LongAdder();
  private final LongAdder directoryCiphertextBytesAuthenticated = new LongAdder();
  private final LongAdder directoryAadBytesAuthenticated = new LongAdder();
  private final LongAdder directoryPlaintextBytesDecrypted = new LongAdder();
  private final LongAdder directoryAeadNanos = new LongAdder();
  private final LongAdder payloadAeadSuccessCount = new LongAdder();
  private final LongAdder payloadAeadFailureCount = new LongAdder();
  private final LongAdder payloadCiphertextBytesAuthenticated = new LongAdder();
  private final LongAdder payloadAadBytesAuthenticated = new LongAdder();
  private final LongAdder payloadPlaintextBytesDecrypted = new LongAdder();
  private final LongAdder payloadAeadNanos = new LongAdder();
  private final LongAdder keyDerivationNanos = new LongAdder();
  private final LongAdder aeadNanos = new LongAdder();
  private final LongAdder outerDecompressionNanos = new LongAdder();
  private final LongAdder eagerOuterDecompressionCount = new LongAdder();
  private final LongAdder lateOuterDecompressionCount = new LongAdder();
  private final LongAdder lightweightDecodeNanos = new LongAdder();
  private final LongAdder compColumnConstructionNanos = new LongAdder();
  private final LongAdder compressedOperatorNanos = new LongAdder();
  private final LongAdder resultRowCount = new LongAdder();
  private final AtomicLong peakPlaintextBufferBytes = new AtomicLong();
  private final ConcurrentMap<String, OperatorMode> operatorModes = new ConcurrentHashMap<>();

  ConfidentialQueryMetrics(String serverQueryId) {
    this.serverQueryId = serverQueryId;
  }

  void identify(long sessionId, String fingerprint) {
    clientSessionId = sessionId;
    queryFingerprint = fingerprint;
  }

  void recordResultRows(long rows) {
    if (rows < 0) {
      throw new IllegalArgumentException("result rows must be non-negative");
    }
    resultRowCount.add(rows);
  }

  @Override
  public void recordChunkSelection(long considered, long selected) {
    chunksConsidered.add(considered);
    chunksSelected.add(selected);
  }

  @Override
  public void recordChunkRead(String filePath, long chunkHeaderOffset) {
    if (!uniqueChunkReads.add(new ChunkReadIdentity(filePath, chunkHeaderOffset))) {
      duplicateChunkReadCount.increment();
    }
  }

  @Override
  public void recordChunkCacheLookup() {
    chunkCacheLookupCount.increment();
  }

  @Override
  public void recordChunkCacheResult(boolean hit, long bytesReturned) {
    if (hit) {
      chunkCacheHitCount.increment();
      chunkCacheBytesReturned.add(bytesReturned);
    } else {
      chunkCacheMissCount.increment();
    }
  }

  @Override
  public void recordPageSelection(long considered, long selected) {
    pagesConsidered.add(considered);
    pagesSelected.add(selected);
  }

  @Override
  public void recordPageReaderOpen() {
    pageReaderOpenCount.increment();
  }

  @Override
  public void recordCryptoUnitSelection(long considered, long selected) {
    cryptoUnitsConsidered.add(considered);
    cryptoUnitsSelected.add(selected);
  }

  @Override
  public void recordSegmentSelection(long considered, long selected) {
    segmentsConsidered.add(considered);
    segmentsSelected.add(selected);
  }

  @Override
  public void recordCiphertextPayloadRead(long bytes) {
    ciphertextPayloadBytesRead.add(bytes);
  }

  @Override
  public void recordBytesRead(long bytes) {
    bytesRead.add(bytes);
  }

  @Override
  public void recordAuthenticatedIndexLookup(long elapsedNanos) {
    authenticatedIndexLookupCount.increment();
    authenticatedIndexLookupNanos.add(elapsedNanos);
  }

  @Override
  public void recordAuthenticatedIndexResult(boolean success) {
    if (success) {
      indexAuthenticationSuccessCount.increment();
    } else {
      indexAuthenticationFailureCount.increment();
    }
  }

  @Override
  public void recordKeyDerivation(long elapsedNanos) {
    keyDerivationNanos.add(elapsedNanos);
  }

  @Override
  public void recordAeadSuccess(
      long ciphertextPayloadBytes,
      long aadBytes,
      long plaintextBytes,
      long tagCount,
      long elapsedNanos) {
    ciphertextBytesAuthenticated.add(ciphertextPayloadBytes);
    aadBytesAuthenticated.add(aadBytes);
    plaintextBytesDecrypted.add(plaintextBytes);
    authenticationTagCount.add(tagCount);
    aeadSuccessCount.increment();
    aeadNanos.add(elapsedNanos);
  }

  @Override
  public void recordAeadFailure(
      long ciphertextPayloadBytes, long aadBytes, long tagCount, long elapsedNanos) {
    ciphertextBytesAuthenticated.add(ciphertextPayloadBytes);
    aadBytesAuthenticated.add(aadBytes);
    authenticationTagCount.add(tagCount);
    aeadFailureCount.increment();
    aeadNanos.add(elapsedNanos);
  }

  @Override
  public void recordDirectoryAeadSuccess(
      long ciphertextPayloadBytes,
      long aadBytes,
      long plaintextBytes,
      long tagCount,
      long elapsedNanos) {
    recordAeadSuccess(ciphertextPayloadBytes, aadBytes, plaintextBytes, tagCount, elapsedNanos);
    directoryAeadSuccessCount.increment();
    directoryCiphertextBytesAuthenticated.add(ciphertextPayloadBytes);
    directoryAadBytesAuthenticated.add(aadBytes);
    directoryPlaintextBytesDecrypted.add(plaintextBytes);
    directoryAeadNanos.add(elapsedNanos);
  }

  @Override
  public void recordDirectoryAeadCacheHit() {
    directoryAeadCacheHitCount.increment();
  }

  @Override
  public void recordPayloadAeadSuccess(
      long ciphertextPayloadBytes,
      long aadBytes,
      long plaintextBytes,
      long tagCount,
      long elapsedNanos) {
    recordAeadSuccess(ciphertextPayloadBytes, aadBytes, plaintextBytes, tagCount, elapsedNanos);
    payloadAeadSuccessCount.increment();
    payloadCiphertextBytesAuthenticated.add(ciphertextPayloadBytes);
    payloadAadBytesAuthenticated.add(aadBytes);
    payloadPlaintextBytesDecrypted.add(plaintextBytes);
    payloadAeadNanos.add(elapsedNanos);
  }

  @Override
  public void recordDirectoryAeadFailure(
      long ciphertextPayloadBytes, long aadBytes, long tagCount, long elapsedNanos) {
    recordAeadFailure(ciphertextPayloadBytes, aadBytes, tagCount, elapsedNanos);
    directoryAeadFailureCount.increment();
  }

  @Override
  public void recordPayloadAeadFailure(
      long ciphertextPayloadBytes, long aadBytes, long tagCount, long elapsedNanos) {
    recordAeadFailure(ciphertextPayloadBytes, aadBytes, tagCount, elapsedNanos);
    payloadAeadFailureCount.increment();
  }

  @Override
  public void recordCompressedOperatorTime(long elapsedNanos) {
    compressedOperatorNanos.add(elapsedNanos);
  }

  @Override
  public void recordOuterDecompression(
      long compressedBytes, long decompressedBytes, long elapsedNanos) {
    outerCompressedBytes.add(compressedBytes);
    outerDecompressedBytes.add(decompressedBytes);
    outerDecompressionNanos.add(elapsedNanos);
  }

  @Override
  public void recordOuterDecompression(
      long compressedBytes, long decompressedBytes, long elapsedNanos, boolean eager) {
    recordOuterDecompression(compressedBytes, decompressedBytes, elapsedNanos);
    if (eager) {
      eagerOuterDecompressionCount.increment();
    } else {
      lateOuterDecompressionCount.increment();
    }
  }

  @Override
  public void recordLightweightDecode(long decodedBytes, long elapsedNanos) {
    lightweightDecodedBytes.add(decodedBytes);
    lightweightDecodeNanos.add(elapsedNanos);
  }

  @Override
  public void recordCompColumnConstruction(long retainedBytes, long elapsedNanos) {
    compColumnBytes.add(retainedBytes);
    compColumnConstructionNanos.add(elapsedNanos);
  }

  @Override
  public void recordPlaintextBufferBytes(long bytes) {
    peakPlaintextBufferBytes.accumulateAndGet(bytes, Math::max);
  }

  @Override
  public void recordOperatorMode(
      String operatorInstance,
      String operatorType,
      String encoding,
      String mode,
      String fallbackReason,
      long materializedRows,
      long materializedBytes) {
    String key = operatorInstance + ':' + operatorType + ':' + encoding + ':' + mode;
    operatorModes.compute(
        key,
        (ignored, previous) ->
            previous == null
                ? new OperatorMode(
                    operatorInstance,
                    operatorType,
                    encoding,
                    mode,
                    fallbackReason,
                    materializedRows,
                    materializedBytes)
                : previous.merge(materializedRows, materializedBytes));
  }

  Map<String, Object> snapshot(
      String runId, String variant, String layout, long serverExecutionNanos, String status) {
    Map<String, Object> result = new LinkedHashMap<>();
    result.put("schema_version", "CCDB-QUERY-TELEMETRY-4");
    result.put("benchmark_run_id", runId);
    result.put("server_query_id", serverQueryId);
    result.put("client_session_id", clientSessionId);
    result.put("query_fingerprint", queryFingerprint);
    result.put("variant", variant);
    result.put("layout", layout);
    result.put("query_status", status);
    result.put("server_execution_ns", serverExecutionNanos);
    result.put("chunks_considered", chunksConsidered.sum());
    result.put("chunks_selected", chunksSelected.sum());
    result.put("unique_chunk_read_count", uniqueChunkReads.size());
    result.put("duplicate_chunk_read_count", duplicateChunkReadCount.sum());
    result.put("chunk_cache_lookup_count", chunkCacheLookupCount.sum());
    result.put("chunk_cache_hit_count", chunkCacheHitCount.sum());
    result.put("chunk_cache_miss_count", chunkCacheMissCount.sum());
    result.put("chunk_cache_bytes_returned", chunkCacheBytesReturned.sum());
    result.put("pages_considered", pagesConsidered.sum());
    result.put("pages_selected", pagesSelected.sum());
    result.put("page_reader_open_count", pageReaderOpenCount.sum());
    result.put("crypto_units_considered", cryptoUnitsConsidered.sum());
    result.put("crypto_units_selected", cryptoUnitsSelected.sum());
    result.put("segments_considered", segmentsConsidered.sum());
    result.put("segments_selected", segmentsSelected.sum());
    result.put("ciphertext_payload_bytes_read", ciphertextPayloadBytesRead.sum());
    result.put("bytes_read", bytesRead.sum());
    result.put("ciphertext_bytes_authenticated", ciphertextBytesAuthenticated.sum());
    result.put("aad_bytes_authenticated", aadBytesAuthenticated.sum());
    result.put("plaintext_bytes_decrypted", plaintextBytesDecrypted.sum());
    result.put("authentication_tag_count", authenticationTagCount.sum());
    result.put("aead_success_count", aeadSuccessCount.sum());
    result.put("aead_failure_count", aeadFailureCount.sum());
    result.put("directory_aead_success_count", directoryAeadSuccessCount.sum());
    result.put("directory_aead_failure_count", directoryAeadFailureCount.sum());
    result.put("directory_aead_cache_hit_count", directoryAeadCacheHitCount.sum());
    result.put(
        "directory_ciphertext_bytes_authenticated", directoryCiphertextBytesAuthenticated.sum());
    result.put("directory_aad_bytes_authenticated", directoryAadBytesAuthenticated.sum());
    result.put("directory_plaintext_bytes_decrypted", directoryPlaintextBytesDecrypted.sum());
    result.put("directory_aead_ns", directoryAeadNanos.sum());
    result.put("payload_aead_success_count", payloadAeadSuccessCount.sum());
    result.put("payload_aead_failure_count", payloadAeadFailureCount.sum());
    result.put("payload_ciphertext_bytes_authenticated", payloadCiphertextBytesAuthenticated.sum());
    result.put("payload_aad_bytes_authenticated", payloadAadBytesAuthenticated.sum());
    result.put("payload_plaintext_bytes_decrypted", payloadPlaintextBytesDecrypted.sum());
    result.put("payload_aead_ns", payloadAeadNanos.sum());
    result.put("outer_compressed_bytes", outerCompressedBytes.sum());
    result.put("outer_decompressed_bytes", outerDecompressedBytes.sum());
    result.put("lightweight_decoded_bytes", lightweightDecodedBytes.sum());
    result.put("compcolumn_bytes", compColumnBytes.sum());
    result.put("peak_plaintext_buffer_bytes", peakPlaintextBufferBytes.get());
    result.put("authenticated_index_lookup_ns", authenticatedIndexLookupNanos.sum());
    result.put("authenticated_index_lookup_count", authenticatedIndexLookupCount.sum());
    result.put("index_authentication_success_count", indexAuthenticationSuccessCount.sum());
    result.put("index_authentication_failure_count", indexAuthenticationFailureCount.sum());
    result.put("key_derivation_ns", keyDerivationNanos.sum());
    result.put("aead_ns", aeadNanos.sum());
    result.put("outer_decompression_ns", outerDecompressionNanos.sum());
    result.put("eager_outer_decompression_count", eagerOuterDecompressionCount.sum());
    result.put("late_outer_decompression_count", lateOuterDecompressionCount.sum());
    result.put(
        "compressed_domain_execution_enabled",
        CompressedDomainReadConfig.isCompressedDomainEnabled());
    result.put(
        "late_decompression_enabled", CompressedDomainReadConfig.isLateDecompressionEnabled());
    result.put("hint_index_enabled", CompressedDomainReadConfig.isHintIndexEnabled());
    result.put("lightweight_decode_ns", lightweightDecodeNanos.sum());
    result.put("compcolumn_construction_ns", compColumnConstructionNanos.sum());
    result.put("compressed_operator_time_ns", compressedOperatorNanos.sum());
    result.put("result_row_count", resultRowCount.sum());
    long direct =
        operatorModes.values().stream().filter(value -> value.mode.equals("DIRECT")).count();
    long partial =
        operatorModes.values().stream().filter(value -> value.mode.equals("PARTIAL")).count();
    long scalarFallback =
        operatorModes.values().stream()
            .filter(value -> value.mode.equals("SCALAR_FALLBACK"))
            .count();
    long materialized =
        operatorModes.values().stream().filter(value -> value.mode.equals("MATERIALIZED")).count();
    result.put("direct_operator_count", direct);
    result.put("partial_operator_count", partial);
    result.put("scalar_fallback_count", scalarFallback);
    result.put("materialized_operator_count", materialized);
    result.put(
        "materialized_rows",
        operatorModes.values().stream().mapToLong(value -> value.materializedRows).sum());
    result.put(
        "materialized_bytes",
        operatorModes.values().stream().mapToLong(value -> value.materializedBytes).sum());
    result.put("operator_modes", operatorModes.values());
    return result;
  }

  private static final class ChunkReadIdentity {
    private final String filePath;
    private final long chunkHeaderOffset;

    private ChunkReadIdentity(String filePath, long chunkHeaderOffset) {
      this.filePath = filePath;
      this.chunkHeaderOffset = chunkHeaderOffset;
    }

    @Override
    public boolean equals(Object other) {
      if (this == other) {
        return true;
      }
      if (!(other instanceof ChunkReadIdentity)) {
        return false;
      }
      ChunkReadIdentity that = (ChunkReadIdentity) other;
      return chunkHeaderOffset == that.chunkHeaderOffset && Objects.equals(filePath, that.filePath);
    }

    @Override
    public int hashCode() {
      return Objects.hash(filePath, chunkHeaderOffset);
    }
  }

  private static final class OperatorMode {
    private final String operatorInstance;
    private final String operatorType;
    private final String encoding;
    private final String mode;
    private final String fallbackReason;
    private final long materializedRows;
    private final long materializedBytes;

    private OperatorMode(
        String operatorInstance,
        String operatorType,
        String encoding,
        String mode,
        String fallbackReason,
        long materializedRows,
        long materializedBytes) {
      this.operatorInstance = operatorInstance;
      this.operatorType = operatorType;
      this.encoding = encoding;
      this.mode = mode;
      this.fallbackReason = fallbackReason;
      this.materializedRows = materializedRows;
      this.materializedBytes = materializedBytes;
    }

    private OperatorMode merge(long rows, long bytes) {
      return new OperatorMode(
          operatorInstance,
          operatorType,
          encoding,
          mode,
          fallbackReason,
          materializedRows + rows,
          materializedBytes + bytes);
    }
  }
}
