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

import org.apache.tsfile.encrypt.segment.AuthenticatedSegmentContainerCodec;
import org.apache.tsfile.encrypt.segment.AuthenticatedTsFileConfig;
import org.apache.tsfile.encrypt.segment.DirectoryDependency;
import org.apache.tsfile.encrypt.segment.SecureFormatError;
import org.apache.tsfile.encrypt.segment.SecureFormatException;
import org.apache.tsfile.encrypt.segment.SegmentDescriptor;
import org.apache.tsfile.encrypt.segment.SegmentDirectory;
import org.apache.tsfile.encrypt.segment.SegmentKind;

/**
 * Deterministic writer-side cost model for choosing segment size and whole-page fallback.
 *
 * <p>Storage decisions account for the canonical compact-directory fields, ciphertext digests and
 * GCM tags instead of charging a guessed per-segment constant. Values not known during analysis
 * (the first file-global nonce and key epoch) use their maximum canonical widths in both layouts.
 * The query score separately charges bytes opened and a small fixed AEAD initialization weight.
 * Both layouts retain compressed-column execution. The caller supplies the stored whole-page size
 * so segment-local compression is compared against the original outer-compressed page.
 */
public final class AuthenticatedSegmentCostModel {

  public static final double DEFAULT_EXPECTED_SELECTIVITY = 0.10;
  public static final double DEFAULT_MAXIMUM_EXTRA_STORAGE_RATIO = 0.20;

  private static final int DIRECTORY_FORMAT_HEADER_BYTES = 2;
  private static final int DIRECTORY_DIGEST_BYTES =
      SegmentDirectory.Entry.COMPACT_CIPHERTEXT_COMMITMENT_SIZE;
  private static final int DIRECTORY_DEPENDENCY_FIXED_BYTES = 33;
  private static final int MAX_SEGMENT_ORDINAL_VARINT_BYTES = 5;
  private static final int MAX_KEY_EPOCH_VARINT_BYTES = 5;
  private static final int MAX_FIRST_NONCE_VARINT_BYTES = 10;
  private static final int AEAD_INVOCATION_EQUIVALENT_BYTES = 256;
  private static final int TARGET_DATA_SEGMENTS = 8;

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

  /** Targets up to eight data segments while respecting the frozen 4--64 KiB bounds. */
  public SegmentPolicy policyForPage(int encodedPageBytes) {
    return policyForPage(
        encodedPageBytes, AuthenticatedTsFileConfig.ADAPTIVE_SEGMENT_LOGICAL_POSITIONS);
  }

  /** Applies an optional logical-position cap independently from the ciphertext byte target. */
  public SegmentPolicy policyForPage(int encodedPageBytes, int targetLogicalPositions) {
    if (encodedPageBytes <= 0 || encodedPageBytes > SegmentPolicy.DEFAULT_MAX_PAGE_BYTES) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    if (targetLogicalPositions < AuthenticatedTsFileConfig.ADAPTIVE_SEGMENT_LOGICAL_POSITIONS
        || targetLogicalPositions > SegmentPolicy.DEFAULT_MAX_LOGICAL_POSITIONS) {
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
    int logicalPositions =
        targetLogicalPositions == AuthenticatedTsFileConfig.ADAPTIVE_SEGMENT_LOGICAL_POSITIONS
            ? target
            : targetLogicalPositions;
    return new SegmentPolicy(
        Integer.MAX_VALUE,
        target,
        logicalPositions,
        SegmentPolicy.DEFAULT_MAX_PAGE_BYTES,
        SegmentPolicy.DEFAULT_MAX_LOGICAL_POSITIONS);
  }

  /** Returns true when the adapter layout should be persisted instead of one WHOLE_PAGE segment. */
  public boolean useSegmentedLayout(EncodingAnalysis analysis) {
    return useSegmentedLayout(analysis, 0, 0, 0, 0);
  }

  /**
   * Returns true when the adapter layout should be persisted instead of one WHOLE_PAGE segment.
   * Codec identifiers are the page defaults used when a segment does not provide an override.
   */
  public boolean useSegmentedLayout(
      EncodingAnalysis analysis,
      int encodingId,
      int dataTypeId,
      int compressionId,
      int featureFlags) {
    if (analysis == null) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    return useSegmentedLayout(
        analysis,
        encodingId,
        dataTypeId,
        compressionId,
        featureFlags,
        analysis.getOriginalEncodedBytes());
  }

  public boolean useSegmentedLayout(
      EncodingAnalysis analysis,
      int encodingId,
      int dataTypeId,
      int compressionId,
      int featureFlags,
      int wholePageStoredBytes) {
    validateIdentifiers(encodingId, dataTypeId, compressionId);
    if (analysis == null) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    long dependencyBytes = 0;
    long dataBytes = 0;
    int dependencySegments = 0;
    int dataSegments = 0;
    for (PlaintextSegmentSpec segment : analysis.getSegments()) {
      int length = segment.getPlaintext().remaining();
      if (isDataSegment(segment.getKind())) {
        dataBytes = Math.addExact(dataBytes, length);
        dataSegments++;
      } else {
        dependencyBytes = Math.addExact(dependencyBytes, length);
        dependencySegments++;
      }
    }
    long segmentedStorage =
        estimatedSegmentedStorageBytes(
            analysis, encodingId, dataTypeId, compressionId, featureFlags);
    long wholePageStorage =
        estimatedWholePageStorageBytes(
            analysis, encodingId, dataTypeId, compressionId, featureFlags, wholePageStoredBytes);
    long extraStorage = Math.max(0, Math.subtractExact(segmentedStorage, wholePageStorage));
    double extraStorageRatio =
        wholePageStorage == 0 ? Double.POSITIVE_INFINITY : (double) extraStorage / wholePageStorage;

    int selectedDataSegments = Math.max(1, (int) Math.ceil(dataSegments * expectedSelectivity));
    double selectedDataBytes =
        dataSegments == 0 ? 0 : dataBytes * ((double) selectedDataSegments / dataSegments);
    long selectedInvocations = Math.addExact(dependencySegments, selectedDataSegments);
    double selectiveCost =
        dependencyBytes
            + selectedDataBytes
            + selectedInvocations * (double) AEAD_INVOCATION_EQUIVALENT_BYTES;
    double wholePageCost = wholePageStoredBytes + (double) AEAD_INVOCATION_EQUIVALENT_BYTES;
    return extraStorageRatio <= maximumExtraStorageRatio && selectiveCost < wholePageCost;
  }

  /** Returns the layout-controlled physical bytes for the proposed compact segmented page. */
  public long estimatedSegmentedStorageBytes(
      EncodingAnalysis analysis,
      int encodingId,
      int dataTypeId,
      int compressionId,
      int featureFlags) {
    validateIdentifiers(encodingId, dataTypeId, compressionId);
    if (analysis == null) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    long plaintextBytes = totalPlaintextBytes(analysis);
    long ciphertextBytes =
        Math.addExact(
            plaintextBytes,
            Math.multiplyExact(
                analysis.getSegments().size(), (long) SegmentDescriptor.GCM_TAG_SIZE));
    return Math.addExact(
        ciphertextBytes,
        Math.addExact(
            AuthenticatedSegmentContainerCodec.HEADER_SIZE + (long) SegmentDescriptor.GCM_TAG_SIZE,
            estimateCompactDirectoryBytes(
                analysis, encodingId, dataTypeId, compressionId, featureFlags)));
  }

  /** Returns the layout-controlled physical bytes for the equivalent WHOLE_PAGE container. */
  public long estimatedWholePageStorageBytes(
      EncodingAnalysis analysis,
      int encodingId,
      int dataTypeId,
      int compressionId,
      int featureFlags) {
    if (analysis == null) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    return estimatedWholePageStorageBytes(
        analysis,
        encodingId,
        dataTypeId,
        compressionId,
        featureFlags,
        analysis.getOriginalEncodedBytes());
  }

  private long estimatedWholePageStorageBytes(
      EncodingAnalysis analysis,
      int encodingId,
      int dataTypeId,
      int compressionId,
      int featureFlags,
      int wholePageStoredBytes) {
    validateIdentifiers(encodingId, dataTypeId, compressionId);
    if (analysis == null) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    long plaintextBytes = wholePageStoredBytes;
    long directoryBytes =
        estimateWholePageDirectoryBytes(
            analysis, plaintextBytes, encodingId, dataTypeId, compressionId, featureFlags);
    return Math.addExact(
        plaintextBytes + SegmentDescriptor.GCM_TAG_SIZE,
        Math.addExact(
            AuthenticatedSegmentContainerCodec.HEADER_SIZE + (long) SegmentDescriptor.GCM_TAG_SIZE,
            directoryBytes));
  }

  private static long estimateCompactDirectoryBytes(
      EncodingAnalysis analysis,
      int encodingId,
      int dataTypeId,
      int compressionId,
      int featureFlags) {
    PlaintextSegmentSpec first = analysis.getSegments().get(0);
    int firstEncoding = first.getEncodingId() < 0 ? encodingId : first.getEncodingId();
    int firstDataType = first.getDataTypeId() < 0 ? dataTypeId : first.getDataTypeId();
    int firstFeatureFlags = featureFlags | first.getFeatureFlags();
    boolean commonEncoding = true;
    boolean commonDataType = true;
    boolean commonFeatureFlags = true;
    for (PlaintextSegmentSpec segment : analysis.getSegments()) {
      commonEncoding &=
          (segment.getEncodingId() < 0 ? encodingId : segment.getEncodingId()) == firstEncoding;
      commonDataType &=
          (segment.getDataTypeId() < 0 ? dataTypeId : segment.getDataTypeId()) == firstDataType;
      commonFeatureFlags &= (featureFlags | segment.getFeatureFlags()) == firstFeatureFlags;
    }
    long size = DIRECTORY_FORMAT_HEADER_BYTES + MAX_KEY_EPOCH_VARINT_BYTES;
    if (commonEncoding) {
      size = Math.addExact(size, unsignedVarIntLength(firstEncoding));
    }
    if (commonDataType) {
      size = Math.addExact(size, unsignedVarIntLength(firstDataType));
    }
    size = Math.addExact(size, unsignedVarIntLength(compressionId));
    if (commonFeatureFlags) {
      size = Math.addExact(size, unsignedVarIntLength(Integer.toUnsignedLong(firstFeatureFlags)));
    }
    size = Math.addExact(size, unsignedVarIntLength(0));
    size = Math.addExact(size, unsignedVarIntLength(analysis.getDirectoryLogicalCount()));
    int pageSelectionFlags = analysis.hasTimeRange() ? SegmentDescriptor.TIME_RANGE_PRESENT : 0;
    size = Math.addExact(size, unsignedVarIntLength(pageSelectionFlags));
    if (analysis.hasTimeRange()) {
      size = Math.addExact(size, signedVarIntLength(analysis.getTimeMin()));
      size = Math.addExact(size, signedVarIntLength(analysis.getTimeMax()));
    }
    size = Math.addExact(size, unsignedVarIntLength(analysis.getDependencies().size()));
    for (DirectoryDependency dependency : analysis.getDependencies()) {
      size = Math.addExact(size, DIRECTORY_DEPENDENCY_FIXED_BYTES);
      size = Math.addExact(size, MAX_SEGMENT_ORDINAL_VARINT_BYTES);
      size = Math.addExact(size, unsignedVarIntLength(dependency.getVersion()));
    }
    size = Math.addExact(size, unsignedVarIntLength(analysis.getSegments().size()));

    long previousLogicalStart = 0;
    long previousTimeMin = 0;
    long previousTimeMax = 0;
    for (int index = 0; index < analysis.getSegments().size(); index++) {
      PlaintextSegmentSpec segment = analysis.getSegments().get(index);
      int resolvedEncoding = segment.getEncodingId() < 0 ? encodingId : segment.getEncodingId();
      int resolvedDataType = segment.getDataTypeId() < 0 ? dataTypeId : segment.getDataTypeId();
      int resolvedFeatureFlags = featureFlags | segment.getFeatureFlags();
      int selectionFlags = segment.hasTimeRange() ? SegmentDescriptor.TIME_RANGE_PRESENT : 0;
      size = Math.addExact(size, 1);
      size =
          Math.addExact(
              size,
              signedVarIntLength(subtractExact(segment.getLogicalStart(), previousLogicalStart)));
      size = Math.addExact(size, unsignedVarIntLength(segment.getLogicalCount()));
      size = Math.addExact(size, unsignedVarIntLength(segment.getPlaintext().remaining()));
      if (!commonEncoding) {
        size = Math.addExact(size, unsignedVarIntLength(resolvedEncoding));
      }
      if (!commonDataType) {
        size = Math.addExact(size, unsignedVarIntLength(resolvedDataType));
      }
      if (!commonFeatureFlags) {
        size =
            Math.addExact(size, unsignedVarIntLength(Integer.toUnsignedLong(resolvedFeatureFlags)));
      }
      size = Math.addExact(size, unsignedVarIntLength(selectionFlags));
      long dependencyIndexUpperBound =
          segment.getDependency() == null ? 0 : analysis.getDependencies().size();
      size = Math.addExact(size, unsignedVarIntLength(dependencyIndexUpperBound));
      if (segment.hasTimeRange()) {
        size =
            Math.addExact(
                size, signedVarIntLength(subtractExact(segment.getTimeMin(), previousTimeMin)));
        size =
            Math.addExact(
                size, signedVarIntLength(subtractExact(segment.getTimeMax(), previousTimeMax)));
      }
      size = Math.addExact(size, index == 0 ? MAX_FIRST_NONCE_VARINT_BYTES : 1);
      size = Math.addExact(size, signedVarIntLength(segment.getCodecParameter0()));
      size = Math.addExact(size, signedVarIntLength(segment.getCodecParameter1()));
      size = Math.addExact(size, DIRECTORY_DIGEST_BYTES);
      previousLogicalStart = segment.getLogicalStart();
      if (segment.hasTimeRange()) {
        previousTimeMin = segment.getTimeMin();
        previousTimeMax = segment.getTimeMax();
      }
    }
    return size;
  }

  private static long estimateWholePageDirectoryBytes(
      EncodingAnalysis analysis,
      long plaintextBytes,
      int encodingId,
      int dataTypeId,
      int compressionId,
      int featureFlags) {
    int selectionFlags = analysis.hasTimeRange() ? SegmentDescriptor.TIME_RANGE_PRESENT : 0;
    long size = DIRECTORY_FORMAT_HEADER_BYTES + MAX_KEY_EPOCH_VARINT_BYTES;
    size = Math.addExact(size, unsignedVarIntLength(encodingId));
    size = Math.addExact(size, unsignedVarIntLength(dataTypeId));
    size = Math.addExact(size, unsignedVarIntLength(compressionId));
    size = Math.addExact(size, unsignedVarIntLength(Integer.toUnsignedLong(featureFlags)));
    size = Math.addExact(size, unsignedVarIntLength(0));
    size = Math.addExact(size, unsignedVarIntLength(analysis.getDirectoryLogicalCount()));
    size = Math.addExact(size, unsignedVarIntLength(selectionFlags));
    if (analysis.hasTimeRange()) {
      size = Math.addExact(size, signedVarIntLength(analysis.getTimeMin()));
      size = Math.addExact(size, signedVarIntLength(analysis.getTimeMax()));
    }
    size = Math.addExact(size, unsignedVarIntLength(0));
    size = Math.addExact(size, unsignedVarIntLength(1));
    size = Math.addExact(size, 1);
    size = Math.addExact(size, signedVarIntLength(0));
    size = Math.addExact(size, unsignedVarIntLength(analysis.getDirectoryLogicalCount()));
    size = Math.addExact(size, unsignedVarIntLength(plaintextBytes));
    size = Math.addExact(size, unsignedVarIntLength(selectionFlags));
    size = Math.addExact(size, unsignedVarIntLength(0));
    if (analysis.hasTimeRange()) {
      size = Math.addExact(size, signedVarIntLength(analysis.getTimeMin()));
      size = Math.addExact(size, signedVarIntLength(analysis.getTimeMax()));
    }
    size = Math.addExact(size, MAX_FIRST_NONCE_VARINT_BYTES);
    size = Math.addExact(size, signedVarIntLength(0));
    size = Math.addExact(size, signedVarIntLength(0));
    return Math.addExact(size, DIRECTORY_DIGEST_BYTES);
  }

  private static long totalPlaintextBytes(EncodingAnalysis analysis) {
    long total = 0;
    for (PlaintextSegmentSpec segment : analysis.getSegments()) {
      total = Math.addExact(total, segment.getPlaintext().remaining());
    }
    return total;
  }

  private static void validateIdentifiers(int encodingId, int dataTypeId, int compressionId) {
    if (encodingId < 0
        || encodingId > 0xFFFF
        || dataTypeId < 0
        || dataTypeId > 0xFFFF
        || compressionId < 0
        || compressionId > 0xFFFF) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
  }

  private static int unsignedVarIntLength(long value) {
    int length = 1;
    long remaining = value;
    while ((remaining >>>= 7) != 0) {
      length++;
    }
    return length;
  }

  private static int signedVarIntLength(long value) {
    return unsignedVarIntLength((value << 1) ^ (value >> 63));
  }

  private static long subtractExact(long value, long base) {
    try {
      return Math.subtractExact(value, base);
    } catch (ArithmeticException e) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT, e);
    }
  }

  private static boolean isDataSegment(SegmentKind kind) {
    return kind.isData();
  }
}
