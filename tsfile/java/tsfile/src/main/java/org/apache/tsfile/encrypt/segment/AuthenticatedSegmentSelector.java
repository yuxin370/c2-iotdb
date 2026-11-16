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
import java.util.EnumMap;
import java.util.List;

/** Encoding-agnostic conservative range selector over an authenticated directory. */
public final class AuthenticatedSegmentSelector {

  /** Selects the complete authenticated page layout without changing segment boundaries. */
  public SegmentSelection selectAll(SegmentDirectory directory) {
    if (directory == null) {
      malformed();
    }
    return new SegmentSelection(directory.getEntries(), java.util.Collections.emptyList());
  }

  public SegmentSelection select(SegmentDirectory directory, QueryRequirement requirement) {
    if (directory == null || requirement == null) {
      malformed();
    }
    List<SegmentDirectory.Entry> entries = directory.getEntries();
    boolean[] selected = new boolean[entries.size()];
    SegmentSelection.SkipReason[] skipReasons = new SegmentSelection.SkipReason[entries.size()];
    EnumMap<SegmentKind, Integer> requiredProducers = new EnumMap<>(SegmentKind.class);
    for (SegmentKind kind : requirement.getRequiredDependencyKinds()) {
      requiredProducers.put(kind, -1);
    }

    boolean allLogical =
        requirement.getLogicalRanges().isEmpty()
            || (requirement.getLogicalRanges().size() == 1
                && requirement.getLogicalRanges().get(0).getStartInclusive()
                    <= directory.getLogicalStart()
                && requirement.getLogicalRanges().get(0).getEndExclusive()
                    >= directory.getLogicalStart() + directory.getLogicalCount());
    for (int i = entries.size() - 1; i >= 0; i--) {
      SegmentDescriptor descriptor = entries.get(i).getDescriptor();
      SegmentKind kind = descriptor.getSegmentKind();
      if (requiredProducers.containsKey(kind)) {
        if (requiredProducers.get(kind) >= 0) {
          dependencyFailed();
        }
        requiredProducers.put(kind, i);
      }
      if (requiredProducers.containsKey(kind)) {
        selected[i] = true;
      }
      if (isDataSegment(kind)
          && requirement.isDataRequired()
          && requirement.matchesFeatureFlags(descriptor.getFeatureFlags())) {
        boolean logicalMatch =
            allLogical || matchesLogical(descriptor, requirement.getLogicalRanges());
        boolean timeMatch = matchesTime(descriptor, requirement.getTimeRanges());
        selected[i] |= logicalMatch && timeMatch;
        if (!logicalMatch) {
          skipReasons[i] = SegmentSelection.SkipReason.OUTSIDE_LOGICAL_RANGE;
        } else if (!timeMatch) {
          skipReasons[i] = SegmentSelection.SkipReason.OUTSIDE_TIME_RANGE;
        }
      }
      // Validated dependencies precede consumers, so seeding and closure share this pass.
      if (selected[i]) {
        int producer = directory.dependencyProducer(i);
        if (producer >= 0) {
          selected[producer] = true;
        }
      }
    }
    for (int producerIndex : requiredProducers.values()) {
      if (producerIndex < 0) {
        dependencyFailed();
      }
    }

    List<SegmentDirectory.Entry> selectedEntries = new ArrayList<>();
    List<SegmentSelection.SkippedEntry> skippedEntries = new ArrayList<>();
    for (int i = 0; i < entries.size(); i++) {
      if (selected[i]) {
        selectedEntries.add(entries.get(i));
      } else if (skipReasons[i] != null) {
        skippedEntries.add(new SegmentSelection.SkippedEntry(entries.get(i), skipReasons[i]));
      }
    }
    return new SegmentSelection(selectedEntries, skippedEntries);
  }

  private static boolean matchesLogical(
      SegmentDescriptor descriptor, List<QueryRequirement.LogicalRange> ranges) {
    if (ranges.isEmpty()) {
      return true;
    }
    long end;
    try {
      end = Math.addExact(descriptor.getLogicalStart(), descriptor.getLogicalCount());
    } catch (ArithmeticException e) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT, e);
    }
    for (QueryRequirement.LogicalRange range : ranges) {
      if (range.intersects(descriptor.getLogicalStart(), end)) {
        return true;
      }
    }
    return false;
  }

  private static boolean matchesTime(
      SegmentDescriptor descriptor, List<QueryRequirement.TimeRange> ranges) {
    if (ranges.isEmpty()
        || (descriptor.getSelectionFlags() & SegmentDescriptor.TIME_RANGE_PRESENT) == 0) {
      return true;
    }
    for (QueryRequirement.TimeRange range : ranges) {
      if (range.intersects(descriptor.getTimeMin(), descriptor.getTimeMax())) {
        return true;
      }
    }
    return false;
  }

  private static boolean isDataSegment(SegmentKind kind) {
    return kind.isData();
  }

  private static void dependencyFailed() {
    throw new SecureFormatException(SecureFormatError.DEPENDENCY_FAILED);
  }

  private static void malformed() {
    throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
  }
}
