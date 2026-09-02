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

import java.security.MessageDigest;
import java.util.ArrayList;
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

    for (int i = 0; i < entries.size(); i++) {
      SegmentDescriptor descriptor = entries.get(i).getDescriptor();
      if (!isDataSegment(descriptor.getSegmentKind())) {
        continue;
      }
      if (!requirement.isDataRequired()) {
        continue;
      }
      if (!requirement.matchesFeatureFlags(descriptor.getFeatureFlags())) {
        continue;
      }
      boolean logicalMatch = matchesLogical(descriptor, requirement.getLogicalRanges());
      boolean timeMatch = matchesTime(descriptor, requirement.getTimeRanges());
      selected[i] = logicalMatch && timeMatch;
      if (!logicalMatch) {
        skipReasons[i] = SegmentSelection.SkipReason.OUTSIDE_LOGICAL_RANGE;
      } else if (!timeMatch) {
        skipReasons[i] = SegmentSelection.SkipReason.OUTSIDE_TIME_RANGE;
      }
    }

    for (SegmentKind requiredKind : requirement.getRequiredDependencyKinds()) {
      int producerIndex = -1;
      for (int i = 0; i < entries.size(); i++) {
        if (entries.get(i).getDescriptor().getSegmentKind() == requiredKind) {
          if (producerIndex >= 0) {
            dependencyFailed();
          }
          producerIndex = i;
        }
      }
      if (producerIndex < 0) {
        dependencyFailed();
      }
      selected[producerIndex] = true;
    }

    for (int i = 0; i < entries.size(); i++) {
      if (selected[i]) {
        includeDependencies(entries, directory.getDependencies(), selected, i);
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

  private static void includeDependencies(
      List<SegmentDirectory.Entry> entries,
      List<DirectoryDependency> dependencies,
      boolean[] selected,
      int consumerIndex) {
    SegmentDescriptor consumer = entries.get(consumerIndex).getDescriptor();
    DirectoryDependency dependency = dependencyFor(consumer, dependencies);
    if (dependency == null) {
      return;
    }
    int producerIndex = -1;
    int consumerRole = consumer.getFeatureFlags() & SegmentDescriptor.STREAM_ROLE_MASK;
    for (int i = 0; i < consumerIndex; i++) {
      SegmentDescriptor producer = entries.get(i).getDescriptor();
      if (producer.getSegmentKind() == dependency.getKind()
          && (producer.getFeatureFlags() & SegmentDescriptor.STREAM_ROLE_MASK) == consumerRole) {
        if (producerIndex >= 0) {
          dependencyFailed();
        }
        producerIndex = i;
      }
    }
    if (producerIndex < 0) {
      dependencyFailed();
    }
    if (!selected[producerIndex]) {
      selected[producerIndex] = true;
      includeDependencies(entries, dependencies, selected, producerIndex);
    }
  }

  private static DirectoryDependency dependencyFor(
      SegmentDescriptor descriptor, List<DirectoryDependency> dependencies) {
    boolean absent = descriptor.getDependencyVersion() == 0;
    int aggregate = descriptor.getDependencyVersion();
    for (byte value : descriptor.getDependencyId()) {
      aggregate |= value;
    }
    for (byte value : descriptor.getDependencyRoot()) {
      aggregate |= value;
    }
    if (aggregate == 0) {
      return null;
    }
    if (absent) {
      dependencyFailed();
    }
    for (DirectoryDependency dependency : dependencies) {
      if (dependency.getVersion() == descriptor.getDependencyVersion()
          && MessageDigest.isEqual(dependency.getId(), descriptor.getDependencyId())
          && MessageDigest.isEqual(dependency.getRoot(), descriptor.getDependencyRoot())) {
        return dependency;
      }
    }
    dependencyFailed();
    return null;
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
