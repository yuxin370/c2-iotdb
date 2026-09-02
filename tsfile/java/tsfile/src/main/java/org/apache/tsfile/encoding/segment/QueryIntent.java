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

import org.apache.tsfile.encrypt.segment.QueryRequirement;
import org.apache.tsfile.encrypt.segment.SecureFormatError;
import org.apache.tsfile.encrypt.segment.SecureFormatException;
import org.apache.tsfile.read.filter.basic.EncodedColumnFilterUtils.ColumnValuePredicate;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/** Immutable page-level facts extracted from a physical query. */
public final class QueryIntent {

  public enum Aggregation {
    NONE,
    COUNT,
    SUM,
    AVG,
    MIN,
    MAX
  }

  public enum ValuePredicateCapability {
    NONE,
    ENCODED_COLUMN,
    MATERIALIZATION_REQUIRED
  }

  public enum ScanOrder {
    ASCENDING,
    DESCENDING
  }

  public enum OuterCompressionMode {
    SEGMENT_CAPABLE,
    WHOLE_PAGE_AUTHENTICATED
  }

  private final int columnOrdinal;
  private final List<QueryRequirement.LogicalRange> logicalRanges;
  private final List<QueryRequirement.TimeRange> timeRanges;
  private final List<QueryRequirement.LogicalRange> deletionRanges;
  private final boolean emptyLogicalSelection;
  private final Set<Integer> projectedColumns;
  private final boolean projectAllColumns;
  private final ValuePredicateCapability valuePredicateCapability;
  private final ColumnValuePredicate valuePredicate;
  private final long offset;
  private final long limit;
  private final boolean alignedNonNullPagination;
  private final Aggregation aggregation;
  private final int windowPreceding;
  private final int windowFollowing;
  private final ScanOrder scanOrder;
  private final boolean strictLeakageMode;
  private final boolean aligned;
  private final boolean timeColumn;
  private final boolean featureEnabled;
  private final boolean authenticatedSegmentFormat;
  private final OuterCompressionMode outerCompressionMode;
  private final int segmentFeatureFlagsMask;
  private final int segmentFeatureFlagsValue;

  private QueryIntent(Builder builder) {
    columnOrdinal = builder.columnOrdinal;
    logicalRanges = immutableCopy(builder.logicalRanges);
    timeRanges = Collections.unmodifiableList(new ArrayList<>(builder.timeRanges));
    deletionRanges = immutableCopy(builder.deletionRanges);
    emptyLogicalSelection = builder.emptyLogicalSelection;
    projectedColumns = Collections.unmodifiableSet(new LinkedHashSet<>(builder.projectedColumns));
    projectAllColumns = builder.projectAllColumns;
    valuePredicateCapability = builder.valuePredicateCapability;
    valuePredicate = builder.valuePredicate;
    offset = builder.offset;
    limit = builder.limit;
    alignedNonNullPagination = builder.alignedNonNullPagination;
    aggregation = builder.aggregation;
    windowPreceding = builder.windowPreceding;
    windowFollowing = builder.windowFollowing;
    scanOrder = builder.scanOrder;
    strictLeakageMode = builder.strictLeakageMode;
    aligned = builder.aligned;
    timeColumn = builder.timeColumn;
    featureEnabled = builder.featureEnabled;
    authenticatedSegmentFormat = builder.authenticatedSegmentFormat;
    outerCompressionMode = builder.outerCompressionMode;
    segmentFeatureFlagsMask = builder.segmentFeatureFlagsMask;
    segmentFeatureFlagsValue = builder.segmentFeatureFlagsValue;
  }

  public static Builder builder(int columnOrdinal) {
    return new Builder(columnOrdinal);
  }

  public int getColumnOrdinal() {
    return columnOrdinal;
  }

  public List<QueryRequirement.LogicalRange> getLogicalRanges() {
    return logicalRanges;
  }

  public List<QueryRequirement.TimeRange> getTimeRanges() {
    return timeRanges;
  }

  public List<QueryRequirement.LogicalRange> getDeletionRanges() {
    return deletionRanges;
  }

  public boolean isEmptyLogicalSelection() {
    return emptyLogicalSelection;
  }

  /** Intersects this page intent with logical positions produced by a paired time-page query. */
  public QueryIntent restrictToLogicalPositions(long[] positions) {
    if (positions == null) {
      malformed();
    }
    long[] sorted = positions;
    for (int index = 1; index < positions.length; index++) {
      if (positions[index] <= positions[index - 1]) {
        sorted = positions.clone();
        java.util.Arrays.sort(sorted);
        break;
      }
    }
    LogicalPositionRanges.Builder selected = LogicalPositionRanges.builder(ScanOrder.ASCENDING);
    for (int index = 0; index < sorted.length; index++) {
      if (sorted[index] < 0 || (index > 0 && sorted[index] == sorted[index - 1])) {
        malformed();
      }
      selected.addPosition(sorted[index]);
    }
    return restrictToLogicalRanges(selected.build());
  }

  /** Intersects this page intent with a compact position selection from a paired page query. */
  public QueryIntent restrictToLogicalRanges(LogicalPositionRanges positions) {
    if (positions == null) {
      malformed();
    }
    Builder copy = copyBuilder();
    copy.logicalRanges.clear();
    copy.emptyLogicalSelection = positions.isEmpty();
    for (QueryRequirement.LogicalRange selected : positions.asAscendingRanges()) {
      if (logicalRanges.isEmpty()) {
        appendLogicalRange(
            copy.logicalRanges, selected.getStartInclusive(), selected.getEndExclusive());
        continue;
      }
      for (QueryRequirement.LogicalRange existing : logicalRanges) {
        long start = Math.max(selected.getStartInclusive(), existing.getStartInclusive());
        long end = Math.min(selected.getEndExclusive(), existing.getEndExclusive());
        if (start < end) {
          appendLogicalRange(copy.logicalRanges, start, end);
        }
      }
    }
    if (copy.logicalRanges.isEmpty()) {
      copy.emptyLogicalSelection = true;
    }
    return copy.build();
  }

  private static void appendLogicalRange(
      List<QueryRequirement.LogicalRange> ranges, long start, long end) {
    if (ranges.isEmpty()) {
      ranges.add(new QueryRequirement.LogicalRange(start, end));
      return;
    }
    int lastIndex = ranges.size() - 1;
    QueryRequirement.LogicalRange last = ranges.get(lastIndex);
    if (start < last.getStartInclusive()) {
      malformed();
    }
    if (start <= last.getEndExclusive()) {
      ranges.set(
          lastIndex,
          new QueryRequirement.LogicalRange(
              last.getStartInclusive(), Math.max(last.getEndExclusive(), end)));
    } else {
      ranges.add(new QueryRequirement.LogicalRange(start, end));
    }
  }

  /** Returns this intent with a page-local output window and scan order. */
  public QueryIntent withPagination(long offset, long limit, ScanOrder order) {
    if (offset < 0 || limit < 0 || order == null) {
      malformed();
    }
    Builder copy = copyBuilder();
    copy.offset = offset;
    copy.limit = limit;
    copy.scanOrder = order;
    copy.alignedNonNullPagination = false;
    return copy.build();
  }

  /**
   * Applies a page-local window to the non-null rows of one aligned value column. This is only
   * valid when that column alone determines row visibility, for example a single-series aligned
   * projection. The authenticated bitmap can then prune value segments before they are opened.
   */
  public QueryIntent withAlignedNonNullPagination(long offset, long limit, ScanOrder order) {
    if (!aligned || timeColumn || hasExactPredicate() || offset < 0 || limit < 0 || order == null) {
      malformed();
    }
    Builder copy = copyBuilder();
    copy.offset = offset;
    copy.limit = limit;
    copy.scanOrder = order;
    copy.alignedNonNullPagination = true;
    return copy.build();
  }

  /** Replaces the logical selection with one authenticated page-local half-open range. */
  public QueryIntent withLogicalRange(long startInclusive, long endExclusive) {
    if (startInclusive < 0 || endExclusive < startInclusive) {
      malformed();
    }
    Builder copy = copyBuilder();
    copy.logicalRanges.clear();
    copy.emptyLogicalSelection = startInclusive == endExclusive;
    if (!copy.emptyLogicalSelection) {
      copy.logicalRanges.add(new QueryRequirement.LogicalRange(startInclusive, endExclusive));
    }
    return copy.build();
  }

  /** Returns this intent with a query-local aggregation capability. */
  public QueryIntent withAggregation(Aggregation value) {
    if (value == null) {
      malformed();
    }
    Builder copy = copyBuilder();
    copy.aggregation = value;
    return copy.build();
  }

  public boolean isProjected() {
    return projectAllColumns || projectedColumns.contains(columnOrdinal);
  }

  public Set<Integer> getProjectedColumns() {
    return projectedColumns;
  }

  public ValuePredicateCapability getValuePredicateCapability() {
    return valuePredicateCapability;
  }

  public ColumnValuePredicate getValuePredicate() {
    return valuePredicate;
  }

  public long getOffset() {
    return offset;
  }

  public long getLimit() {
    return limit;
  }

  public boolean isAlignedNonNullPagination() {
    return alignedNonNullPagination;
  }

  public Aggregation getAggregation() {
    return aggregation;
  }

  public int getWindowPreceding() {
    return windowPreceding;
  }

  public int getWindowFollowing() {
    return windowFollowing;
  }

  public ScanOrder getScanOrder() {
    return scanOrder;
  }

  public boolean isStrictLeakageMode() {
    return strictLeakageMode;
  }

  public boolean isAligned() {
    return aligned;
  }

  public boolean isTimeColumn() {
    return timeColumn;
  }

  public boolean isFeatureEnabled() {
    return featureEnabled;
  }

  public boolean isAuthenticatedSegmentFormat() {
    return authenticatedSegmentFormat;
  }

  public OuterCompressionMode getOuterCompressionMode() {
    return outerCompressionMode;
  }

  public int getSegmentFeatureFlagsMask() {
    return segmentFeatureFlagsMask;
  }

  public int getSegmentFeatureFlagsValue() {
    return segmentFeatureFlagsValue;
  }

  public boolean hasExactPredicate() {
    return !timeRanges.isEmpty() || valuePredicateCapability != ValuePredicateCapability.NONE;
  }

  /** Rebinds a physical column identity derived by the trusted reader, not by a query caller. */
  public QueryIntent forColumnOrdinal(int trustedColumnOrdinal) {
    if (trustedColumnOrdinal < 0) {
      malformed();
    }
    return copyBuilder(trustedColumnOrdinal).build();
  }

  private static List<QueryRequirement.LogicalRange> immutableCopy(
      List<QueryRequirement.LogicalRange> ranges) {
    return Collections.unmodifiableList(new ArrayList<>(ranges));
  }

  private Builder copyBuilder() {
    return copyBuilder(columnOrdinal);
  }

  private Builder copyBuilder(int trustedColumnOrdinal) {
    Builder copy = new Builder(trustedColumnOrdinal);
    copy.logicalRanges.addAll(logicalRanges);
    copy.timeRanges.addAll(timeRanges);
    copy.deletionRanges.addAll(deletionRanges);
    copy.emptyLogicalSelection = emptyLogicalSelection;
    copy.projectedColumns.addAll(projectedColumns);
    copy.projectAllColumns = projectAllColumns;
    copy.valuePredicateCapability = valuePredicateCapability;
    copy.valuePredicate = valuePredicate;
    copy.offset = offset;
    copy.limit = limit;
    copy.alignedNonNullPagination = alignedNonNullPagination;
    copy.aggregation = aggregation;
    copy.windowPreceding = windowPreceding;
    copy.windowFollowing = windowFollowing;
    copy.scanOrder = scanOrder;
    copy.strictLeakageMode = strictLeakageMode;
    copy.aligned = aligned;
    copy.timeColumn = timeColumn;
    copy.featureEnabled = featureEnabled;
    copy.authenticatedSegmentFormat = authenticatedSegmentFormat;
    copy.outerCompressionMode = outerCompressionMode;
    copy.segmentFeatureFlagsMask = segmentFeatureFlagsMask;
    copy.segmentFeatureFlagsValue = segmentFeatureFlagsValue;
    return copy;
  }

  public static final class Builder {
    private final int columnOrdinal;
    private final List<QueryRequirement.LogicalRange> logicalRanges = new ArrayList<>();
    private final List<QueryRequirement.TimeRange> timeRanges = new ArrayList<>();
    private final List<QueryRequirement.LogicalRange> deletionRanges = new ArrayList<>();
    private boolean emptyLogicalSelection;
    private final Set<Integer> projectedColumns = new LinkedHashSet<>();
    private boolean projectAllColumns = true;
    private ValuePredicateCapability valuePredicateCapability = ValuePredicateCapability.NONE;
    private ColumnValuePredicate valuePredicate;
    private long offset;
    private long limit = Long.MAX_VALUE;
    private boolean alignedNonNullPagination;
    private Aggregation aggregation = Aggregation.NONE;
    private int windowPreceding;
    private int windowFollowing;
    private ScanOrder scanOrder = ScanOrder.ASCENDING;
    private boolean strictLeakageMode;
    private boolean aligned;
    private boolean timeColumn;
    private boolean featureEnabled = true;
    private boolean authenticatedSegmentFormat = true;
    private OuterCompressionMode outerCompressionMode = OuterCompressionMode.SEGMENT_CAPABLE;
    private int segmentFeatureFlagsMask;
    private int segmentFeatureFlagsValue;

    private Builder(int columnOrdinal) {
      if (columnOrdinal < 0) {
        malformed();
      }
      this.columnOrdinal = columnOrdinal;
    }

    public Builder addLogicalRange(long startInclusive, long endExclusive) {
      emptyLogicalSelection = false;
      logicalRanges.add(new QueryRequirement.LogicalRange(startInclusive, endExclusive));
      return this;
    }

    public Builder addTimeRange(long minimumInclusive, long maximumInclusive) {
      timeRanges.add(new QueryRequirement.TimeRange(minimumInclusive, maximumInclusive));
      return this;
    }

    public Builder addDeletionRange(long startInclusive, long endExclusive) {
      deletionRanges.add(new QueryRequirement.LogicalRange(startInclusive, endExclusive));
      return this;
    }

    public Builder projectOnly(int... columnOrdinals) {
      if (columnOrdinals == null) {
        malformed();
      }
      projectAllColumns = false;
      projectedColumns.clear();
      for (int projected : columnOrdinals) {
        if (projected < 0 || !projectedColumns.add(projected)) {
          malformed();
        }
      }
      return this;
    }

    public Builder valuePredicate(
        ValuePredicateCapability capability, ColumnValuePredicate predicate) {
      if (capability == null || capability == ValuePredicateCapability.NONE || predicate == null) {
        malformed();
      }
      valuePredicateCapability = capability;
      valuePredicate = predicate;
      return this;
    }

    public Builder pagination(long offset, long limit) {
      if (offset < 0 || limit < 0) {
        malformed();
      }
      this.offset = offset;
      this.limit = limit;
      return this;
    }

    public Builder aggregation(Aggregation value) {
      if (value == null) {
        malformed();
      }
      aggregation = value;
      return this;
    }

    public Builder windowHalo(int preceding, int following) {
      if (preceding < 0 || following < 0) {
        malformed();
      }
      windowPreceding = preceding;
      windowFollowing = following;
      return this;
    }

    public Builder scanOrder(ScanOrder value) {
      if (value == null) {
        malformed();
      }
      scanOrder = value;
      return this;
    }

    public Builder strictLeakageMode() {
      strictLeakageMode = true;
      return this;
    }

    public Builder aligned() {
      aligned = true;
      return this;
    }

    public Builder timeColumn() {
      timeColumn = true;
      return this;
    }

    public Builder featureEnabled(boolean value) {
      featureEnabled = value;
      return this;
    }

    public Builder authenticatedSegmentFormat(boolean value) {
      authenticatedSegmentFormat = value;
      return this;
    }

    public Builder outerCompressionMode(OuterCompressionMode value) {
      if (value == null) {
        malformed();
      }
      outerCompressionMode = value;
      return this;
    }

    public Builder segmentFeatureFlags(int mask, int value) {
      if ((value & ~mask) != 0) {
        malformed();
      }
      segmentFeatureFlagsMask = mask;
      segmentFeatureFlagsValue = value;
      return this;
    }

    public QueryIntent build() {
      if ((valuePredicateCapability == ValuePredicateCapability.NONE) != (valuePredicate == null)
          || (aligned && timeColumn)
          || (alignedNonNullPagination
              && (!aligned
                  || timeColumn
                  || valuePredicateCapability != ValuePredicateCapability.NONE))) {
        malformed();
      }
      return new QueryIntent(this);
    }
  }

  private static void malformed() {
    throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
  }
}
