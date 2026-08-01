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

package org.apache.tsfile.read;

/**
 * Stable, secret-free description of the path used by the most recent public reader query.
 *
 * <p>The report deliberately excludes file/page/segment identities, physical offsets, nonce
 * material and encoding-specific descriptor details. It is suitable for tests and aggregate
 * telemetry labels, but is not a replacement for authenticated-format verification.
 */
public final class AuthenticatedQueryExecutionReport {

  public enum Mode {
    NOT_EXECUTED,
    FEATURE_OFF_V4,
    AUTHENTICATED_SELECTIVE_DIRECT,
    AUTHENTICATED_SELECTIVE_MATERIALIZED,
    AUTHENTICATED_WHOLE_PAGE_FALLBACK
  }

  public enum FallbackReason {
    NONE,
    FORCED_ALL_MATERIALIZATION,
    OPERATOR_REQUIRES_MATERIALIZATION,
    CROSS_DEVICE_SELECTION,
    NON_ALIGNED_LAYOUT,
    DELETION_REQUIRES_MATERIALIZATION,
    CHUNK_LAYOUT_MISMATCH,
    UNSUPPORTED_ENCODING,
    SELECTIVE_EXECUTION_DECLINED,
    PARTITION_CONSTRAINT
  }

  private static final AuthenticatedQueryExecutionReport NOT_EXECUTED =
      new AuthenticatedQueryExecutionReport(Mode.NOT_EXECUTED, FallbackReason.NONE, 0, 0, 0);
  private static final AuthenticatedQueryExecutionReport FEATURE_OFF =
      new AuthenticatedQueryExecutionReport(Mode.FEATURE_OFF_V4, FallbackReason.NONE, 0, 0, 0);

  private final Mode mode;
  private final FallbackReason fallbackReason;
  private final long selectedCiphertextBytes;
  private final long availableCiphertextBytes;
  private final long openedSegmentCount;

  private AuthenticatedQueryExecutionReport(
      Mode mode,
      FallbackReason fallbackReason,
      long selectedCiphertextBytes,
      long availableCiphertextBytes,
      long openedSegmentCount) {
    if (mode == null
        || fallbackReason == null
        || selectedCiphertextBytes < 0
        || availableCiphertextBytes < selectedCiphertextBytes
        || openedSegmentCount < 0
        || ((mode == Mode.AUTHENTICATED_WHOLE_PAGE_FALLBACK)
            != (fallbackReason != FallbackReason.NONE))) {
      throw new IllegalArgumentException();
    }
    this.mode = mode;
    this.fallbackReason = fallbackReason;
    this.selectedCiphertextBytes = selectedCiphertextBytes;
    this.availableCiphertextBytes = availableCiphertextBytes;
    this.openedSegmentCount = openedSegmentCount;
  }

  static AuthenticatedQueryExecutionReport notExecuted() {
    return NOT_EXECUTED;
  }

  static AuthenticatedQueryExecutionReport featureOff() {
    return FEATURE_OFF;
  }

  static AuthenticatedQueryExecutionReport selective(boolean materialized) {
    return selective(materialized, 0, 0, 0);
  }

  static AuthenticatedQueryExecutionReport selective(
      boolean materialized,
      long selectedCiphertextBytes,
      long availableCiphertextBytes,
      long openedSegmentCount) {
    return new AuthenticatedQueryExecutionReport(
        materialized
            ? Mode.AUTHENTICATED_SELECTIVE_MATERIALIZED
            : Mode.AUTHENTICATED_SELECTIVE_DIRECT,
        FallbackReason.NONE,
        selectedCiphertextBytes,
        availableCiphertextBytes,
        openedSegmentCount);
  }

  static AuthenticatedQueryExecutionReport fallback(FallbackReason reason) {
    return fallback(reason, 0, 0, 0);
  }

  static AuthenticatedQueryExecutionReport fallback(
      FallbackReason reason,
      long selectedCiphertextBytes,
      long availableCiphertextBytes,
      long openedSegmentCount) {
    if (reason == null || reason == FallbackReason.NONE) {
      throw new IllegalArgumentException();
    }
    return new AuthenticatedQueryExecutionReport(
        Mode.AUTHENTICATED_WHOLE_PAGE_FALLBACK,
        reason,
        selectedCiphertextBytes,
        availableCiphertextBytes,
        openedSegmentCount);
  }

  public Mode getMode() {
    return mode;
  }

  public FallbackReason getFallbackReason() {
    return fallbackReason;
  }

  public long getSelectedCiphertextBytes() {
    return selectedCiphertextBytes;
  }

  public long getAvailableCiphertextBytes() {
    return availableCiphertextBytes;
  }

  public long getOpenedSegmentCount() {
    return openedSegmentCount;
  }
}
