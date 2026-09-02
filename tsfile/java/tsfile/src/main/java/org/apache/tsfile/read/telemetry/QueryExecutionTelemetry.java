/*
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements.  See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership.  The ASF licenses this file
 * to You under the Apache License, Version 2.0 (the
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

package org.apache.tsfile.read.telemetry;

/**
 * Query-scoped, secret-free read-path telemetry.
 *
 * <p>The caller passes this object explicitly from its query context. Implementations must be
 * thread-safe because one query may execute on several drivers. The default instance avoids any
 * feature-off allocation or global mutable state.
 */
public interface QueryExecutionTelemetry {

  QueryExecutionTelemetry NONE = new QueryExecutionTelemetry() {};

  default void recordChunkSelection(long considered, long selected) {}

  /** Records the physical identity of a chunk read during this query. */
  default void recordChunkRead(String filePath, long chunkHeaderOffset) {}

  /** Records one lookup that actually entered the shared chunk cache. */
  default void recordChunkCacheLookup() {}

  /** Records the outcome of a shared chunk-cache lookup. */
  default void recordChunkCacheResult(boolean hit, long bytesReturned) {}

  default void recordPageSelection(long considered, long selected) {}

  /** Records one top-level page reader admitted to a chunk reader. */
  default void recordPageReaderOpen() {}

  default void recordCryptoUnitSelection(long considered, long selected) {}

  /** Records segment candidates and the dependency-closed cover selected for this query. */
  default void recordSegmentSelection(long considered, long selected) {}

  default void recordCiphertextPayloadRead(long bytes) {}

  default void recordBytesRead(long bytes) {}

  default void recordAuthenticatedIndexLookup(long elapsedNanos) {}

  /** Records whether an authenticated position-index lookup completed successfully. */
  default void recordAuthenticatedIndexResult(boolean success) {}

  default void recordKeyDerivation(long elapsedNanos) {}

  default void recordAeadSuccess(
      long ciphertextPayloadBytes,
      long aadBytes,
      long plaintextBytes,
      long tagCount,
      long elapsedNanos) {}

  /** Directory/index authentication, kept separate from segment-payload authentication. */
  default void recordDirectoryAeadSuccess(
      long ciphertextPayloadBytes,
      long aadBytes,
      long plaintextBytes,
      long tagCount,
      long elapsedNanos) {
    recordAeadSuccess(ciphertextPayloadBytes, aadBytes, plaintextBytes, tagCount, elapsedNanos);
  }

  /** Records reuse of an immutable directory whose AEAD verification already succeeded. */
  default void recordDirectoryAeadCacheHit() {}

  /** Segment-payload authentication. */
  default void recordPayloadAeadSuccess(
      long ciphertextPayloadBytes,
      long aadBytes,
      long plaintextBytes,
      long tagCount,
      long elapsedNanos) {
    recordAeadSuccess(ciphertextPayloadBytes, aadBytes, plaintextBytes, tagCount, elapsedNanos);
  }

  default void recordAeadFailure(
      long ciphertextPayloadBytes, long aadBytes, long tagCount, long elapsedNanos) {}

  default void recordDirectoryAeadFailure(
      long ciphertextPayloadBytes, long aadBytes, long tagCount, long elapsedNanos) {
    recordAeadFailure(ciphertextPayloadBytes, aadBytes, tagCount, elapsedNanos);
  }

  default void recordPayloadAeadFailure(
      long ciphertextPayloadBytes, long aadBytes, long tagCount, long elapsedNanos) {
    recordAeadFailure(ciphertextPayloadBytes, aadBytes, tagCount, elapsedNanos);
  }

  default void recordCompressedOperatorTime(long elapsedNanos) {}

  default void recordOuterDecompression(
      long compressedBytes, long decompressedBytes, long elapsedNanos) {}

  /** Records whether outer decompression occurred during reader construction or on first access. */
  default void recordOuterDecompression(
      long compressedBytes, long decompressedBytes, long elapsedNanos, boolean eager) {
    recordOuterDecompression(compressedBytes, decompressedBytes, elapsedNanos);
  }

  default void recordLightweightDecode(long decodedBytes, long elapsedNanos) {}

  default void recordCompColumnConstruction(long retainedBytes, long elapsedNanos) {}

  default void recordPlaintextBufferBytes(long bytes) {}

  default void recordOperatorMode(
      String operatorInstance,
      String operatorType,
      String encoding,
      String mode,
      String fallbackReason,
      long materializedRows,
      long materializedBytes) {}
}
