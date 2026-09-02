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

/** Bounded writer-side policy shared by encoding-specific segment analyzers. */
public final class SegmentPolicy {

  public static final int DEFAULT_MAX_PAGE_BYTES = 64 * 1024 * 1024;
  public static final int DEFAULT_MAX_LOGICAL_POSITIONS = 16 * 1024 * 1024;
  public static final int MIN_TARGET_SEGMENT_BYTES = 4 * 1024;
  public static final int MAX_TARGET_SEGMENT_BYTES = 64 * 1024;

  private final int naturalUnitsPerSegment;
  private final int targetSegmentBytes;
  private final int targetLogicalPositions;
  private final int maxPageBytes;
  private final int maxLogicalPositions;

  public SegmentPolicy(int naturalUnitsPerSegment, int maxPageBytes, int maxLogicalPositions) {
    this(naturalUnitsPerSegment, 0, maxPageBytes, maxLogicalPositions);
  }

  public SegmentPolicy(
      int naturalUnitsPerSegment,
      int targetSegmentBytes,
      int maxPageBytes,
      int maxLogicalPositions) {
    this(
        naturalUnitsPerSegment,
        targetSegmentBytes,
        targetSegmentBytes == 0 ? maxLogicalPositions : targetSegmentBytes,
        maxPageBytes,
        maxLogicalPositions);
  }

  public SegmentPolicy(
      int naturalUnitsPerSegment,
      int targetSegmentBytes,
      int targetLogicalPositions,
      int maxPageBytes,
      int maxLogicalPositions) {
    if (naturalUnitsPerSegment <= 0
        || (targetSegmentBytes != 0
            && (targetSegmentBytes < MIN_TARGET_SEGMENT_BYTES
                || targetSegmentBytes > MAX_TARGET_SEGMENT_BYTES))
        || targetLogicalPositions <= 0
        || targetLogicalPositions > maxLogicalPositions
        || maxPageBytes <= 0
        || maxPageBytes > DEFAULT_MAX_PAGE_BYTES
        || maxLogicalPositions <= 0
        || maxLogicalPositions > DEFAULT_MAX_LOGICAL_POSITIONS) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    this.naturalUnitsPerSegment = naturalUnitsPerSegment;
    this.targetSegmentBytes = targetSegmentBytes;
    this.targetLogicalPositions = targetLogicalPositions;
    this.maxPageBytes = maxPageBytes;
    this.maxLogicalPositions = maxLogicalPositions;
  }

  public static SegmentPolicy oneNaturalUnit() {
    return new SegmentPolicy(1, DEFAULT_MAX_PAGE_BYTES, DEFAULT_MAX_LOGICAL_POSITIONS);
  }

  /**
   * Creates a byte target and an equal logical-position cap for highly compressed natural units.
   */
  public static SegmentPolicy targetBytes(int targetSegmentBytes) {
    return new SegmentPolicy(
        Integer.MAX_VALUE,
        targetSegmentBytes,
        DEFAULT_MAX_PAGE_BYTES,
        DEFAULT_MAX_LOGICAL_POSITIONS);
  }

  public int getNaturalUnitsPerSegment() {
    return naturalUnitsPerSegment;
  }

  /** Zero means that only the natural-unit count controls grouping. */
  public int getTargetSegmentBytes() {
    return targetSegmentBytes;
  }

  public int getTargetLogicalPositions() {
    return targetLogicalPositions;
  }

  public int getMaxPageBytes() {
    return maxPageBytes;
  }

  public int getMaxLogicalPositions() {
    return maxLogicalPositions;
  }
}
