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

import org.apache.tsfile.encrypt.segment.DirectoryDependency;
import org.apache.tsfile.encrypt.segment.SecureFormatError;
import org.apache.tsfile.encrypt.segment.SecureFormatException;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** Immutable output of one encoding adapter's bounded page analysis. */
public final class EncodingAnalysis {

  private final List<PlaintextSegmentSpec> segments;
  private final List<DirectoryDependency> dependencies;
  private final int directoryLogicalCount;
  private final boolean hasTimeRange;
  private final long timeMin;
  private final long timeMax;
  private final int originalEncodedBytes;
  private final boolean bytePreserving;

  public EncodingAnalysis(
      ByteBuffer originalEncodedPage,
      List<PlaintextSegmentSpec> segments,
      List<DirectoryDependency> dependencies,
      int directoryLogicalCount,
      boolean hasTimeRange,
      long timeMin,
      long timeMax) {
    this(
        originalEncodedPage,
        segments,
        dependencies,
        directoryLogicalCount,
        hasTimeRange,
        timeMin,
        timeMax,
        true);
  }

  public static EncodingAnalysis losslesslyReframed(
      ByteBuffer originalEncodedPage,
      List<PlaintextSegmentSpec> segments,
      List<DirectoryDependency> dependencies,
      int directoryLogicalCount,
      boolean hasTimeRange,
      long timeMin,
      long timeMax) {
    return new EncodingAnalysis(
        originalEncodedPage,
        segments,
        dependencies,
        directoryLogicalCount,
        hasTimeRange,
        timeMin,
        timeMax,
        false);
  }

  private EncodingAnalysis(
      ByteBuffer originalEncodedPage,
      List<PlaintextSegmentSpec> segments,
      List<DirectoryDependency> dependencies,
      int directoryLogicalCount,
      boolean hasTimeRange,
      long timeMin,
      long timeMax,
      boolean bytePreserving) {
    if (originalEncodedPage == null
        || segments == null
        || segments.isEmpty()
        || dependencies == null
        || directoryLogicalCount < 0
        || (hasTimeRange && timeMin > timeMax)
        || (!hasTimeRange && (timeMin != 0 || timeMax != 0))) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    if (bytePreserving) {
      verifyExactConcatenation(originalEncodedPage, segments);
    }
    this.segments = Collections.unmodifiableList(new ArrayList<>(segments));
    this.dependencies = Collections.unmodifiableList(new ArrayList<>(dependencies));
    this.directoryLogicalCount = directoryLogicalCount;
    this.hasTimeRange = hasTimeRange;
    this.timeMin = timeMin;
    this.timeMax = timeMax;
    this.originalEncodedBytes = originalEncodedPage.remaining();
    this.bytePreserving = bytePreserving;
  }

  private static void verifyExactConcatenation(
      ByteBuffer original, List<PlaintextSegmentSpec> segments) {
    long total = 0;
    try {
      for (PlaintextSegmentSpec segment : segments) {
        total = Math.addExact(total, segment.getPlaintext().remaining());
      }
    } catch (ArithmeticException e) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT, e);
    }
    if (total != original.remaining() || total > Integer.MAX_VALUE) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    ByteBuffer expected = original.duplicate();
    for (PlaintextSegmentSpec segment : segments) {
      ByteBuffer actual = segment.getPlaintext();
      while (actual.hasRemaining()) {
        if (!expected.hasRemaining() || actual.get() != expected.get()) {
          throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
        }
      }
    }
    if (expected.hasRemaining()) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
  }

  /** Retains the analyzed boundaries after each payload has been independently compressed. */
  public EncodingAnalysis withCompressedSegments(List<PlaintextSegmentSpec> compressedSegments) {
    return new EncodingAnalysis(this, compressedSegments);
  }

  private EncodingAnalysis(
      EncodingAnalysis original, List<PlaintextSegmentSpec> compressedSegments) {
    segments = Collections.unmodifiableList(new ArrayList<>(compressedSegments));
    dependencies = original.dependencies;
    directoryLogicalCount = original.directoryLogicalCount;
    hasTimeRange = original.hasTimeRange;
    timeMin = original.timeMin;
    timeMax = original.timeMax;
    originalEncodedBytes = original.originalEncodedBytes;
    bytePreserving = false;
  }

  public List<PlaintextSegmentSpec> getSegments() {
    return segments;
  }

  public List<DirectoryDependency> getDependencies() {
    return dependencies;
  }

  public int getDirectoryLogicalCount() {
    return directoryLogicalCount;
  }

  public boolean hasTimeRange() {
    return hasTimeRange;
  }

  public long getTimeMin() {
    return timeMin;
  }

  public long getTimeMax() {
    return timeMax;
  }

  public int getOriginalEncodedBytes() {
    return originalEncodedBytes;
  }

  public boolean isBytePreserving() {
    return bytePreserving;
  }
}
