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

package org.apache.tsfile.encrypt.segment;

/** Stable, secret-free counters for secure-format lifecycle and query-path observability. */
@FunctionalInterface
public interface SecureTelemetry {

  SecureTelemetry NONE = (event, objectCount, byteCount) -> {};

  enum Event {
    EPOCH_RESERVATION_FORCED,
    SEGMENT_SEALED,
    SEGMENT_OPENED,
    DIRECTORY_VERIFIED,
    DIRECTORY_CACHE_HIT,
    DIRECTORY_CACHE_MISS,
    CIPHERTEXT_PREFLIGHT_VERIFIED,
    MANIFEST_SEALED,
    MANIFEST_VERIFIED,
    AUTHENTICATION_REJECTED,
    FORMAT_REJECTED,
    QUERY_COMMITTED,
    QUERY_ABORTED,
    QUERY_FALLBACK,
    PAIRED_QUERY_COMMITTED,
    PAIRED_QUERY_ABORTED
  }

  /** Records only stable event identity and non-negative aggregate counts. */
  void record(Event event, long objectCount, long byteCount);
}
