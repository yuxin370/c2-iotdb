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

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** Immutable dependency-closed segment cover and its merged physical reads. */
public final class SegmentSelection {

  public enum SkipReason {
    OUTSIDE_LOGICAL_RANGE,
    OUTSIDE_TIME_RANGE
  }

  private final List<SegmentDirectory.Entry> selectedEntries;
  private final List<SkippedEntry> skippedEntries;
  private final List<PhysicalRange> physicalRanges;

  SegmentSelection(
      List<SegmentDirectory.Entry> selectedEntries, List<SkippedEntry> skippedEntries) {
    this.selectedEntries = Collections.unmodifiableList(new ArrayList<>(selectedEntries));
    this.skippedEntries = Collections.unmodifiableList(new ArrayList<>(skippedEntries));
    this.physicalRanges = Collections.unmodifiableList(mergePhysicalRanges(selectedEntries));
  }

  public List<SegmentDirectory.Entry> getSelectedEntries() {
    return selectedEntries;
  }

  public List<SkippedEntry> getSkippedEntries() {
    return skippedEntries;
  }

  public List<PhysicalRange> getPhysicalRanges() {
    return physicalRanges;
  }

  public boolean includesOrdinal(int ordinal) {
    for (SegmentDirectory.Entry entry : selectedEntries) {
      if (entry.getDescriptor().getSegmentOrdinal() == ordinal) {
        return true;
      }
    }
    return false;
  }

  private static List<PhysicalRange> mergePhysicalRanges(
      List<SegmentDirectory.Entry> selectedEntries) {
    List<PhysicalRange> result = new ArrayList<>();
    for (SegmentDirectory.Entry entry : selectedEntries) {
      SegmentDescriptor descriptor = entry.getDescriptor();
      long start = descriptor.getCiphertextOffset();
      long end = Math.addExact(start, descriptor.getCiphertextLength());
      if (!result.isEmpty() && result.get(result.size() - 1).endExclusive == start) {
        PhysicalRange previous = result.remove(result.size() - 1);
        result.add(new PhysicalRange(previous.startInclusive, end));
      } else {
        result.add(new PhysicalRange(start, end));
      }
    }
    return result;
  }

  public static final class SkippedEntry {
    private final SegmentDirectory.Entry entry;
    private final SkipReason reason;

    SkippedEntry(SegmentDirectory.Entry entry, SkipReason reason) {
      this.entry = entry;
      this.reason = reason;
    }

    public SegmentDirectory.Entry getEntry() {
      return entry;
    }

    public SkipReason getReason() {
      return reason;
    }
  }

  public static final class PhysicalRange {
    private final long startInclusive;
    private final long endExclusive;

    private PhysicalRange(long startInclusive, long endExclusive) {
      this.startInclusive = startInclusive;
      this.endExclusive = endExclusive;
    }

    public long getStartInclusive() {
      return startInclusive;
    }

    public long getEndExclusive() {
      return endExclusive;
    }
  }
}
