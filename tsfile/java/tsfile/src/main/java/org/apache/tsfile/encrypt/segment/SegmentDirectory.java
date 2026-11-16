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

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** Immutable, fully validated page-level directory for authenticated segments. */
public final class SegmentDirectory {

  public static final int MAX_SEGMENTS = 1_048_576;
  public static final int MAX_DEPENDENCIES = 65_536;

  private final PageIdentity pageIdentity;
  private final long logicalStart;
  private final int logicalCount;
  private final int selectionFlags;
  private final long timeMin;
  private final long timeMax;
  private final long ciphertextAreaLength;
  private final List<DirectoryDependency> dependencies;
  private final List<Entry> entries;
  private final int[] dependencyIndexes;
  private final int[] dependencyProducers;

  private SegmentDirectory(Builder builder) {
    pageIdentity = builder.pageIdentity;
    logicalStart = builder.logicalStart;
    logicalCount = builder.logicalCount;
    selectionFlags = builder.selectionFlags;
    timeMin = builder.timeMin;
    timeMax = builder.timeMax;
    ciphertextAreaLength = builder.ciphertextAreaLength;
    dependencies = Collections.unmodifiableList(new ArrayList<>(builder.dependencies));
    entries = Collections.unmodifiableList(new ArrayList<>(builder.entries));
    dependencyIndexes = new int[entries.size()];
    dependencyProducers = new int[entries.size()];
    Arrays.fill(dependencyIndexes, -1);
    Arrays.fill(dependencyProducers, -1);
    validate();
  }

  public static Builder builder(PageIdentity pageIdentity) {
    return new Builder(pageIdentity);
  }

  private void validate() {
    if (pageIdentity == null
        || logicalStart < 0
        || logicalCount < 0
        || ciphertextAreaLength < 0
        || dependencies.size() > MAX_DEPENDENCIES
        || entries.isEmpty()
        || entries.size() > MAX_SEGMENTS) {
      malformed();
    }
    long pageLogicalEnd = checkedAdd(logicalStart, logicalCount);
    boolean pageHasTime = (selectionFlags & SegmentDescriptor.TIME_RANGE_PRESENT) != 0;
    if ((pageHasTime && timeMin > timeMax) || (!pageHasTime && (timeMin != 0 || timeMax != 0))) {
      malformed();
    }

    Map<ByteBuffer, Integer> dependenciesById = new HashMap<>();
    for (int i = 0; i < dependencies.size(); i++) {
      if (dependenciesById.put(ByteBuffer.wrap(dependencies.get(i).getId()), i) != null) {
        throw new SecureFormatException(SecureFormatError.DEPENDENCY_FAILED);
      }
    }

    long expectedOffset = 0;
    Map<Integer, Long> previousDataEnds = new HashMap<>();
    Map<Integer, Integer> producersByKindAndRole = new HashMap<>();
    for (int i = 0; i < entries.size(); i++) {
      Entry entry = entries.get(i);
      SegmentDescriptor descriptor = entry.descriptor;
      pageIdentity.verify(descriptor);
      if (descriptor.getSegmentOrdinal() != i
          || descriptor.getCiphertextOffset() != expectedOffset) {
        malformed();
      }
      expectedOffset = checkedAdd(expectedOffset, descriptor.getCiphertextLength());
      if (expectedOffset > ciphertextAreaLength) {
        malformed();
      }

      int dependencyIndex = dependencyIndex(descriptor, dependenciesById);
      dependencyIndexes[i] = dependencyIndex;
      if (dependencyIndex >= 0) {
        DirectoryDependency dependency = dependencies.get(dependencyIndex);
        int consumerRole = descriptor.getFeatureFlags() & SegmentDescriptor.STREAM_ROLE_MASK;
        Integer producer = producersByKindAndRole.get(consumerRole | dependency.getKind().getId());
        if (producer == null || producer < 0) {
          throw new SecureFormatException(SecureFormatError.DEPENDENCY_FAILED);
        }
        dependencyProducers[i] = producer;
      }
      int producerKey =
          (descriptor.getFeatureFlags() & SegmentDescriptor.STREAM_ROLE_MASK)
              | descriptor.getSegmentKind().getId();
      producersByKindAndRole.merge(producerKey, i, (previous, current) -> -1);

      if (isDataSegment(descriptor.getSegmentKind())) {
        int streamRole = descriptor.getFeatureFlags() & SegmentDescriptor.STREAM_ROLE_MASK;
        long previousDataEnd = previousDataEnds.getOrDefault(streamRole, logicalStart);
        long segmentEnd = checkedAdd(descriptor.getLogicalStart(), descriptor.getLogicalCount());
        if (descriptor.getLogicalStart() < previousDataEnd || segmentEnd > pageLogicalEnd) {
          malformed();
        }
        previousDataEnds.put(streamRole, segmentEnd);
      }
      boolean segmentHasTime =
          (descriptor.getSelectionFlags() & SegmentDescriptor.TIME_RANGE_PRESENT) != 0;
      if (segmentHasTime
          && (!pageHasTime
              || descriptor.getTimeMin() < timeMin
              || descriptor.getTimeMax() > timeMax)) {
        malformed();
      }
    }
    if (expectedOffset != ciphertextAreaLength) {
      malformed();
    }
  }

  private int dependencyIndex(
      SegmentDescriptor descriptor, Map<ByteBuffer, Integer> dependenciesById) {
    byte[] id = descriptor.getDependencyId();
    byte[] root = descriptor.getDependencyRoot();
    boolean absent = descriptor.getDependencyVersion() == 0 && allZero(id) && allZero(root);
    if (absent) {
      return -1;
    }
    if (descriptor.getDependencyVersion() <= 0) {
      throw new SecureFormatException(SecureFormatError.DEPENDENCY_FAILED);
    }
    Integer index = dependenciesById.get(ByteBuffer.wrap(id));
    if (index != null && dependencies.get(index).matches(descriptor)) {
      return index;
    }
    throw new SecureFormatException(SecureFormatError.DEPENDENCY_FAILED);
  }

  int dependencyIndexPlusOne(SegmentDescriptor descriptor) {
    return dependencyIndexes[descriptor.getSegmentOrdinal()] + 1;
  }

  int dependencyProducer(int ordinal) {
    return dependencyProducers[ordinal];
  }

  private static boolean isDataSegment(SegmentKind kind) {
    return kind.isData();
  }

  private static boolean allZero(byte[] value) {
    int aggregate = 0;
    for (byte current : value) {
      aggregate |= current;
    }
    return aggregate == 0;
  }

  private static long checkedAdd(long left, int right) {
    try {
      return Math.addExact(left, Integer.toUnsignedLong(right));
    } catch (ArithmeticException e) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT, e);
    }
  }

  private static long checkedAdd(long left, long right) {
    try {
      return Math.addExact(left, right);
    } catch (ArithmeticException e) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT, e);
    }
  }

  private static void malformed() {
    throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
  }

  public PageIdentity getPageIdentity() {
    return pageIdentity;
  }

  public long getLogicalStart() {
    return logicalStart;
  }

  public int getLogicalCount() {
    return logicalCount;
  }

  public int getSelectionFlags() {
    return selectionFlags;
  }

  public long getTimeMin() {
    return timeMin;
  }

  public long getTimeMax() {
    return timeMax;
  }

  public long getCiphertextAreaLength() {
    return ciphertextAreaLength;
  }

  public List<DirectoryDependency> getDependencies() {
    return dependencies;
  }

  public List<Entry> getEntries() {
    return entries;
  }

  /** Descriptor plus commitment to its exact stored ciphertext and GCM tag. */
  public static final class Entry {
    public static final int COMPACT_CIPHERTEXT_COMMITMENT_SIZE = 16;
    static final int LEGACY_CIPHERTEXT_COMMITMENT_SIZE = 32;

    private final SegmentDescriptor descriptor;
    private final byte[] ciphertextDigest;

    public Entry(SegmentDescriptor descriptor, byte[] ciphertextDigest) {
      if (descriptor == null
          || ciphertextDigest == null
          || (ciphertextDigest.length != COMPACT_CIPHERTEXT_COMMITMENT_SIZE
              && ciphertextDigest.length != LEGACY_CIPHERTEXT_COMMITMENT_SIZE)) {
        malformed();
      }
      this.descriptor = descriptor;
      this.ciphertextDigest = Arrays.copyOf(ciphertextDigest, ciphertextDigest.length);
    }

    public SegmentDescriptor getDescriptor() {
      return descriptor;
    }

    public byte[] getCiphertextDigest() {
      return Arrays.copyOf(ciphertextDigest, ciphertextDigest.length);
    }

    boolean digestMatches(byte[] actual) {
      return SegmentHashes.matches(ciphertextDigest, actual);
    }
  }

  /** Mutable construction helper; validation occurs atomically at build time. */
  public static final class Builder {
    private final PageIdentity pageIdentity;
    private long logicalStart;
    private int logicalCount;
    private int selectionFlags;
    private long timeMin;
    private long timeMax;
    private long ciphertextAreaLength;
    private final List<DirectoryDependency> dependencies = new ArrayList<>();
    private final List<Entry> entries = new ArrayList<>();

    private Builder(PageIdentity pageIdentity) {
      this.pageIdentity = pageIdentity;
    }

    public Builder logicalRange(long start, int count) {
      logicalStart = start;
      logicalCount = count;
      return this;
    }

    public Builder selectionFlags(int value) {
      selectionFlags = value;
      return this;
    }

    public Builder timeRange(long minimum, long maximum) {
      timeMin = minimum;
      timeMax = maximum;
      return this;
    }

    public Builder ciphertextAreaLength(long value) {
      ciphertextAreaLength = value;
      return this;
    }

    public Builder addDependency(DirectoryDependency dependency) {
      dependencies.add(dependency);
      return this;
    }

    public Builder addEntry(Entry entry) {
      entries.add(entry);
      return this;
    }

    public SegmentDirectory build() {
      return new SegmentDirectory(this);
    }
  }
}
