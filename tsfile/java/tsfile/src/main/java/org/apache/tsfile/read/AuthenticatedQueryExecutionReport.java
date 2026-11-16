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
    AUTHENTICATED_ENCODED_PARTIAL_FALLBACK,
    AUTHENTICATED_WHOLE_PAGE_FALLBACK
  }

  /** Physical secure-file layout, independent of the SQL operator implementation. */
  public enum StorageLayout {
    NOT_APPLICABLE,
    UNKNOWN,
    PAGE_PRESERVING,
    MIXED,
    SEGMENTED_SELECTIVE
  }

  /** Granularity at which authenticated ciphertext was opened. */
  public enum AuthenticationReadMode {
    NOT_APPLICABLE,
    PAGE_AUTHENTICATED,
    MIXED,
    SEGMENT_SELECTED
  }

  /** Representation used by the computation after authentication. */
  public enum OperatorMode {
    NOT_EXECUTED,
    DIRECT,
    PARTIAL,
    SCALAR_FALLBACK,
    MATERIALIZED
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
      new AuthenticatedQueryExecutionReport(Mode.NOT_EXECUTED, FallbackReason.NONE, 0, 0, 0, 0);
  private static final AuthenticatedQueryExecutionReport FEATURE_OFF =
      new AuthenticatedQueryExecutionReport(Mode.FEATURE_OFF_V4, FallbackReason.NONE, 0, 0, 0, 0);

  private final Mode mode;
  private final StorageLayout storageLayout;
  private final AuthenticationReadMode authenticationReadMode;
  private final OperatorMode operatorMode;
  private final FallbackReason fallbackReason;
  private final long selectedCiphertextBytes;
  private final long availableCiphertextBytes;
  private final long openedSegmentCount;
  private final long physicalBytesRead;

  private AuthenticatedQueryExecutionReport(
      Mode mode,
      FallbackReason fallbackReason,
      long selectedCiphertextBytes,
      long availableCiphertextBytes,
      long openedSegmentCount,
      long physicalBytesRead) {
    if (mode == null
        || fallbackReason == null
        || selectedCiphertextBytes < 0
        || availableCiphertextBytes < selectedCiphertextBytes
        || openedSegmentCount < 0
        || physicalBytesRead < 0
        || ((mode == Mode.AUTHENTICATED_WHOLE_PAGE_FALLBACK
                || mode == Mode.AUTHENTICATED_ENCODED_PARTIAL_FALLBACK)
            != (fallbackReason != FallbackReason.NONE))) {
      throw new IllegalArgumentException();
    }
    this.mode = mode;
    switch (mode) {
      case AUTHENTICATED_SELECTIVE_DIRECT:
        storageLayout = StorageLayout.SEGMENTED_SELECTIVE;
        authenticationReadMode = AuthenticationReadMode.SEGMENT_SELECTED;
        operatorMode = OperatorMode.DIRECT;
        break;
      case AUTHENTICATED_SELECTIVE_MATERIALIZED:
        storageLayout = StorageLayout.SEGMENTED_SELECTIVE;
        authenticationReadMode = AuthenticationReadMode.SEGMENT_SELECTED;
        operatorMode = OperatorMode.MATERIALIZED;
        break;
      case AUTHENTICATED_ENCODED_PARTIAL_FALLBACK:
        throw new IllegalArgumentException("encoded fallback requires explicit execution modes");
      case AUTHENTICATED_WHOLE_PAGE_FALLBACK:
        storageLayout = StorageLayout.UNKNOWN;
        authenticationReadMode = AuthenticationReadMode.PAGE_AUTHENTICATED;
        operatorMode = OperatorMode.MATERIALIZED;
        break;
      case NOT_EXECUTED:
      case FEATURE_OFF_V4:
        storageLayout = StorageLayout.NOT_APPLICABLE;
        authenticationReadMode = AuthenticationReadMode.NOT_APPLICABLE;
        operatorMode = OperatorMode.NOT_EXECUTED;
        break;
      default:
        throw new IllegalStateException();
    }
    this.fallbackReason = fallbackReason;
    this.selectedCiphertextBytes = selectedCiphertextBytes;
    this.availableCiphertextBytes = availableCiphertextBytes;
    this.openedSegmentCount = openedSegmentCount;
    this.physicalBytesRead = physicalBytesRead;
  }

  private AuthenticatedQueryExecutionReport(
      Mode mode,
      StorageLayout storageLayout,
      AuthenticationReadMode authenticationReadMode,
      OperatorMode operatorMode,
      FallbackReason fallbackReason,
      long selectedCiphertextBytes,
      long availableCiphertextBytes,
      long openedSegmentCount,
      long physicalBytesRead) {
    if (mode != Mode.AUTHENTICATED_ENCODED_PARTIAL_FALLBACK
        || storageLayout == null
        || storageLayout == StorageLayout.NOT_APPLICABLE
        || authenticationReadMode == null
        || authenticationReadMode == AuthenticationReadMode.NOT_APPLICABLE
        || operatorMode != OperatorMode.PARTIAL
        || fallbackReason == null
        || fallbackReason == FallbackReason.NONE
        || selectedCiphertextBytes < 0
        || availableCiphertextBytes < selectedCiphertextBytes
        || openedSegmentCount < 0
        || physicalBytesRead < 0) {
      throw new IllegalArgumentException();
    }
    this.mode = mode;
    this.storageLayout = storageLayout;
    this.authenticationReadMode = authenticationReadMode;
    this.operatorMode = operatorMode;
    this.fallbackReason = fallbackReason;
    this.selectedCiphertextBytes = selectedCiphertextBytes;
    this.availableCiphertextBytes = availableCiphertextBytes;
    this.openedSegmentCount = openedSegmentCount;
    this.physicalBytesRead = physicalBytesRead;
  }

  private AuthenticatedQueryExecutionReport(
      AuthenticatedQueryExecutionReport report, StorageLayout layout) {
    mode = report.mode;
    storageLayout = layout;
    authenticationReadMode =
        layout == StorageLayout.PAGE_PRESERVING
            ? AuthenticationReadMode.PAGE_AUTHENTICATED
            : layout == StorageLayout.MIXED
                ? AuthenticationReadMode.MIXED
                : AuthenticationReadMode.SEGMENT_SELECTED;
    operatorMode = report.operatorMode;
    fallbackReason = report.fallbackReason;
    selectedCiphertextBytes = report.selectedCiphertextBytes;
    availableCiphertextBytes = report.availableCiphertextBytes;
    openedSegmentCount = report.openedSegmentCount;
    physicalBytesRead = report.physicalBytesRead;
  }

  AuthenticatedQueryExecutionReport withReadLayout(StorageLayout layout) {
    return layout != null
            && (mode == Mode.AUTHENTICATED_SELECTIVE_DIRECT
                || mode == Mode.AUTHENTICATED_SELECTIVE_MATERIALIZED)
        ? new AuthenticatedQueryExecutionReport(this, layout)
        : this;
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
    return selective(
        materialized,
        selectedCiphertextBytes,
        availableCiphertextBytes,
        openedSegmentCount,
        selectedCiphertextBytes);
  }

  static AuthenticatedQueryExecutionReport selective(
      boolean materialized,
      long selectedCiphertextBytes,
      long availableCiphertextBytes,
      long openedSegmentCount,
      long physicalBytesRead) {
    return new AuthenticatedQueryExecutionReport(
        materialized
            ? Mode.AUTHENTICATED_SELECTIVE_MATERIALIZED
            : Mode.AUTHENTICATED_SELECTIVE_DIRECT,
        FallbackReason.NONE,
        selectedCiphertextBytes,
        availableCiphertextBytes,
        openedSegmentCount,
        physicalBytesRead);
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
        openedSegmentCount,
        0);
  }

  /**
   * Reports a verified full-page hand-off to the normal encoded-column reader.
   *
   * <p>This is deliberately {@link OperatorMode#PARTIAL}: authentication could not remain
   * selective, but the normal page reader may still preserve RLE, dictionary or delta Columns. It
   * must not be grouped with a logical-row materialization unless a later operator explicitly
   * reports that boundary.
   */
  static AuthenticatedQueryExecutionReport encodedFallback(
      FallbackReason reason,
      StorageLayout storageLayout,
      long availableCiphertextBytes,
      long physicalBytesRead) {
    AuthenticationReadMode readMode;
    switch (storageLayout) {
      case PAGE_PRESERVING:
        readMode = AuthenticationReadMode.PAGE_AUTHENTICATED;
        break;
      case SEGMENTED_SELECTIVE:
        readMode = AuthenticationReadMode.SEGMENT_SELECTED;
        break;
      case UNKNOWN:
        readMode = AuthenticationReadMode.PAGE_AUTHENTICATED;
        break;
      default:
        throw new IllegalArgumentException();
    }
    return new AuthenticatedQueryExecutionReport(
        Mode.AUTHENTICATED_ENCODED_PARTIAL_FALLBACK,
        storageLayout,
        readMode,
        OperatorMode.PARTIAL,
        reason,
        0,
        availableCiphertextBytes,
        0,
        physicalBytesRead);
  }

  public Mode getMode() {
    return mode;
  }

  public StorageLayout getStorageLayout() {
    return storageLayout;
  }

  public AuthenticationReadMode getAuthenticationReadMode() {
    return authenticationReadMode;
  }

  public OperatorMode getOperatorMode() {
    return operatorMode;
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

  /** Actual authenticated page header/directory/frame bytes issued by the selective reader. */
  public long getPhysicalBytesRead() {
    return physicalBytesRead;
  }
}
