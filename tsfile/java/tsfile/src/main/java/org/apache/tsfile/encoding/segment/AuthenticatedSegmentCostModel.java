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

package org.apache.tsfile.encoding.segment;

import org.apache.tsfile.encrypt.segment.SecureFormatError;
import org.apache.tsfile.encrypt.segment.SecureFormatException;
import org.apache.tsfile.encrypt.segment.SegmentDescriptor;
import org.apache.tsfile.encrypt.segment.SegmentKind;

/**
 * Deterministic writer-side cost model for choosing segment size and whole-page fallback.
 *
 * <p>The estimates intentionally use conservative upper bounds rather than benchmark-derived
 * constants: one compact-directory entry is charged 80 bytes (including its ciphertext digest), and
 * one AEAD invocation is charged as 1024 equivalent bytes. A page remains segmented only when the
 * estimated selective-open cost is lower than whole-page open and the additional physical overhead
 * is within the configured bound. A single data segment is retained because it still enables the
 * existing compressed-column adapter without increasing AEAD invocation count.
 */
public final class AuthenticatedSegmentCostModel {

  public static final double DEFAULT_EXPECTED_SELECTIVITY = 0.10;
  public static final double DEFAULT_MAXIMUM_EXTRA_STORAGE_RATIO = 0.20;

  private static final int ESTIMATED_DIRECTORY_ENTRY_BYTES = 80;
  private static final int AEAD_INVOCATION_EQUIVALENT_BYTES = 1024;
  private static final int TARGET_DATA_SEGMENTS = 4;

  private final double expectedSelectivity;
  private final double maximumExtraStorageRatio;

  public AuthenticatedSegmentCostModel(
      double expectedSelectivity, double maximumExtraStorageRatio) {
    if (!Double.isFinite(expectedSelectivity)
        || expectedSelectivity <= 0
        || expectedSelectivity > 1
        || !Double.isFinite(maximumExtraStorageRatio)
        || maximumExtraStorageRatio < 0) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    this.expectedSelectivity = expectedSelectivity;
    this.maximumExtraStorageRatio = maximumExtraStorageRatio;
  }

  public static AuthenticatedSegmentCostModel defaults() {
    return new AuthenticatedSegmentCostModel(
        DEFAULT_EXPECTED_SELECTIVITY, DEFAULT_MAXIMUM_EXTRA_STORAGE_RATIO);
  }

  /** Targets approximately four data segments while respecting the frozen 4--64 KiB bounds. */
  public SegmentPolicy policyForPage(int encodedPageBytes) {
    if (encodedPageBytes <= 0 || encodedPageBytes > SegmentPolicy.DEFAULT_MAX_PAGE_BYTES) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    int unrounded = Math.max(1, encodedPageBytes / TARGET_DATA_SEGMENTS);
    int target = Integer.highestOneBit(unrounded);
    if (target < unrounded && target < SegmentPolicy.MAX_TARGET_SEGMENT_BYTES) {
      target <<= 1;
    }
    target =
        Math.max(
            SegmentPolicy.MIN_TARGET_SEGMENT_BYTES,
            Math.min(SegmentPolicy.MAX_TARGET_SEGMENT_BYTES, target));
    return SegmentPolicy.targetBytes(target);
  }

  /** Returns true when the adapter layout should be persisted instead of one WHOLE_PAGE segment. */
  public boolean useSegmentedLayout(EncodingAnalysis analysis) {
    if (analysis == null) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    long totalPlaintextBytes = 0;
    long dependencyBytes = 0;
    long dataBytes = 0;
    int dependencySegments = 0;
    int dataSegments = 0;
    for (PlaintextSegmentSpec segment : analysis.getSegments()) {
      int length = segment.getPlaintext().remaining();
      totalPlaintextBytes = Math.addExact(totalPlaintextBytes, length);
      if (isDataSegment(segment.getKind())) {
        dataBytes = Math.addExact(dataBytes, length);
        dataSegments++;
      } else {
        dependencyBytes = Math.addExact(dependencyBytes, length);
        dependencySegments++;
      }
    }
    if (dataSegments <= 1) {
      return true;
    }

    long extraPerSegment =
        Math.addExact(SegmentDescriptor.GCM_TAG_SIZE, (long) ESTIMATED_DIRECTORY_ENTRY_BYTES);
    long extraStorage = Math.multiplyExact(analysis.getSegments().size() - 1L, extraPerSegment);
    double extraStorageRatio =
        totalPlaintextBytes == 0
            ? Double.POSITIVE_INFINITY
            : (double) extraStorage / totalPlaintextBytes;

    int selectedDataSegments = Math.max(1, (int) Math.ceil(dataSegments * expectedSelectivity));
    double selectedDataBytes = dataBytes * expectedSelectivity;
    long selectedInvocations = Math.addExact(dependencySegments, selectedDataSegments);
    double selectiveCost =
        dependencyBytes
            + selectedDataBytes
            + selectedInvocations * (double) AEAD_INVOCATION_EQUIVALENT_BYTES;
    double wholePageCost = totalPlaintextBytes + (double) AEAD_INVOCATION_EQUIVALENT_BYTES;
    return extraStorageRatio <= maximumExtraStorageRatio && selectiveCost < wholePageCost;
  }

  private static boolean isDataSegment(SegmentKind kind) {
    return kind == SegmentKind.WHOLE_PAGE
        || kind == SegmentKind.RLE_RUNS
        || kind == SegmentKind.DICT_IDS
        || kind == SegmentKind.TS2DIFF_PACKS;
  }
}
