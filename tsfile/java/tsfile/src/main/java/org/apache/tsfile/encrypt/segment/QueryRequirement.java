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

/** Immutable P0 range subset of the frozen query-to-segment selection contract. */
public final class QueryRequirement {

  private final List<LogicalRange> logicalRanges;
  private final List<TimeRange> timeRanges;
  private final List<SegmentKind> requiredDependencyKinds;
  private final boolean dataRequired;
  private final int featureFlagsMask;
  private final int featureFlagsValue;

  private QueryRequirement(Builder builder) {
    logicalRanges = Collections.unmodifiableList(new ArrayList<>(builder.logicalRanges));
    timeRanges = Collections.unmodifiableList(new ArrayList<>(builder.timeRanges));
    requiredDependencyKinds =
        Collections.unmodifiableList(new ArrayList<>(builder.requiredDependencyKinds));
    dataRequired = builder.dataRequired;
    featureFlagsMask = builder.featureFlagsMask;
    featureFlagsValue = builder.featureFlagsValue;
  }

  public static Builder builder() {
    return new Builder();
  }

  public List<LogicalRange> getLogicalRanges() {
    return logicalRanges;
  }

  public List<TimeRange> getTimeRanges() {
    return timeRanges;
  }

  public List<SegmentKind> getRequiredDependencyKinds() {
    return requiredDependencyKinds;
  }

  public boolean isDataRequired() {
    return dataRequired;
  }

  public boolean matchesFeatureFlags(int featureFlags) {
    return (featureFlags & featureFlagsMask) == featureFlagsValue;
  }

  /** Half-open logical-position range. */
  public static final class LogicalRange {
    private final long startInclusive;
    private final long endExclusive;

    public LogicalRange(long startInclusive, long endExclusive) {
      if (startInclusive < 0 || endExclusive <= startInclusive) {
        malformed();
      }
      this.startInclusive = startInclusive;
      this.endExclusive = endExclusive;
    }

    public long getStartInclusive() {
      return startInclusive;
    }

    public long getEndExclusive() {
      return endExclusive;
    }

    boolean intersects(long start, long end) {
      return start < endExclusive && startInclusive < end;
    }
  }

  /** Closed timestamp range, avoiding a {@code Long.MAX_VALUE + 1} representation. */
  public static final class TimeRange {
    private final long minimumInclusive;
    private final long maximumInclusive;

    public TimeRange(long minimumInclusive, long maximumInclusive) {
      if (minimumInclusive > maximumInclusive) {
        malformed();
      }
      this.minimumInclusive = minimumInclusive;
      this.maximumInclusive = maximumInclusive;
    }

    public long getMinimumInclusive() {
      return minimumInclusive;
    }

    public long getMaximumInclusive() {
      return maximumInclusive;
    }

    boolean intersects(long minimum, long maximum) {
      return minimum <= maximumInclusive && minimumInclusive <= maximum;
    }
  }

  public static final class Builder {
    private final List<LogicalRange> logicalRanges = new ArrayList<>();
    private final List<TimeRange> timeRanges = new ArrayList<>();
    private final List<SegmentKind> requiredDependencyKinds = new ArrayList<>();
    private boolean dataRequired = true;
    private int featureFlagsMask;
    private int featureFlagsValue;

    private Builder() {}

    public Builder addLogicalRange(long startInclusive, long endExclusive) {
      logicalRanges.add(new LogicalRange(startInclusive, endExclusive));
      return this;
    }

    public Builder addTimeRange(long minimumInclusive, long maximumInclusive) {
      timeRanges.add(new TimeRange(minimumInclusive, maximumInclusive));
      return this;
    }

    public Builder requireDependency(SegmentKind kind) {
      if (kind == null || requiredDependencyKinds.contains(kind)) {
        malformed();
      }
      requiredDependencyKinds.add(kind);
      return this;
    }

    public Builder metadataOnly() {
      dataRequired = false;
      return this;
    }

    public Builder requireFeatureFlags(int mask, int value) {
      if ((value & ~mask) != 0) {
        malformed();
      }
      featureFlagsMask = mask;
      featureFlagsValue = value;
      return this;
    }

    public QueryRequirement build() {
      return new QueryRequirement(this);
    }
  }

  private static void malformed() {
    throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
  }
}
