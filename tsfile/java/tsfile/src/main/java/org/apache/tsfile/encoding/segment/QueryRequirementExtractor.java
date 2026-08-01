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

import org.apache.tsfile.encoding.segment.QueryIntent.Aggregation;
import org.apache.tsfile.encoding.segment.QueryIntent.OuterCompressionMode;
import org.apache.tsfile.encoding.segment.QueryIntent.ScanOrder;
import org.apache.tsfile.encoding.segment.QueryIntent.ValuePredicateCapability;
import org.apache.tsfile.encoding.segment.QueryPlan.FallbackReason;
import org.apache.tsfile.encoding.segment.QueryPlan.Phase;
import org.apache.tsfile.encrypt.segment.AuthenticatedSegmentContainer;
import org.apache.tsfile.encrypt.segment.LeakageMode;
import org.apache.tsfile.encrypt.segment.QueryRequirement;
import org.apache.tsfile.encrypt.segment.SecureFormatError;
import org.apache.tsfile.encrypt.segment.SecureFormatException;
import org.apache.tsfile.encrypt.segment.SegmentDirectory;
import org.apache.tsfile.encrypt.segment.SegmentKind;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;

/** Converts physical query facts into conservative, dependency-closed segment requirements. */
public final class QueryRequirementExtractor {

  public QueryPlan extract(AuthenticatedSegmentContainer container, QueryIntent intent) {
    if (container == null || intent == null) {
      malformed();
    }
    SegmentDirectory directory = container.getDirectory();
    if (directory.getPageIdentity().getColumnOrdinal() != intent.getColumnOrdinal()) {
      throw new SecureFormatException(SecureFormatError.IDENTITY_MISMATCH);
    }

    List<QueryRequirement.LogicalRange> rows = candidateRows(directory, intent);
    boolean paginationPending = intent.hasExactPredicate();
    if (!paginationPending) {
      rows = paginate(rows, intent.getOffset(), intent.getLimit(), intent.getScanOrder());
    }

    FallbackReason fallback = fallbackReason(container, intent);
    if (isHardFallback(fallback)) {
      return plan(Phase.METADATA_ONLY, fallback, metadataOnly(), rows, rows, paginationPending);
    }
    if (rows.isEmpty()) {
      return plan(Phase.EMPTY, fallback, metadataOnly(), rows, rows, paginationPending);
    }

    boolean dataRequired = dataRequired(intent);
    if (intent.isAligned() && (dataRequired || intent.getAggregation() == Aggregation.COUNT)) {
      QueryRequirement bitmapRequirement =
          QueryRequirement.builder()
              .metadataOnly()
              .requireDependency(SegmentKind.ALIGNED_BITMAP)
              .build();
      return plan(
          Phase.ALIGNED_BITMAP,
          fallback,
          bitmapRequirement,
          rows,
          Collections.emptyList(),
          paginationPending);
    }
    if (!dataRequired) {
      return plan(Phase.METADATA_ONLY, fallback, metadataOnly(), rows, rows, paginationPending);
    }
    return plan(Phase.DATA, fallback, dataRequirement(rows, intent), rows, rows, paginationPending);
  }

  public QueryPlan resolveAligned(
      QueryPlan bitmapPlan, AlignedBitmapIndex bitmap, QueryIntent intent) {
    if (bitmapPlan == null
        || bitmap == null
        || intent == null
        || bitmapPlan.getPhase() != Phase.ALIGNED_BITMAP
        || !intent.isAligned()) {
      malformed();
    }
    long maximumRow = 0;
    for (QueryRequirement.LogicalRange rows : bitmapPlan.getRowRanges()) {
      maximumRow = Math.max(maximumRow, rows.getEndExclusive());
    }
    if (maximumRow > bitmap.getRowCount()) {
      malformed();
    }
    List<QueryRequirement.LogicalRange> values = bitmap.mapRanges(bitmapPlan.getRowRanges());
    boolean dataRequired = dataRequired(intent) && !values.isEmpty();
    return plan(
        dataRequired ? Phase.DATA : Phase.METADATA_ONLY,
        bitmapPlan.getFallbackReason(),
        dataRequired ? dataRequirement(values, intent) : metadataOnly(),
        bitmapPlan.getRowRanges(),
        values,
        bitmapPlan.isPaginationPending());
  }

  private static QueryPlan plan(
      Phase phase,
      FallbackReason fallback,
      QueryRequirement requirement,
      List<QueryRequirement.LogicalRange> rows,
      List<QueryRequirement.LogicalRange> values,
      boolean paginationPending) {
    return new QueryPlan(phase, fallback, requirement, rows, values, paginationPending);
  }

  private static QueryRequirement metadataOnly() {
    return QueryRequirement.builder().metadataOnly().build();
  }

  private static QueryRequirement dataRequirement(
      List<QueryRequirement.LogicalRange> ranges, QueryIntent intent) {
    QueryRequirement.Builder builder = QueryRequirement.builder();
    for (QueryRequirement.LogicalRange range : ranges) {
      builder.addLogicalRange(range.getStartInclusive(), range.getEndExclusive());
    }
    if (intent.isTimeColumn()) {
      for (QueryRequirement.TimeRange range : intent.getTimeRanges()) {
        builder.addTimeRange(range.getMinimumInclusive(), range.getMaximumInclusive());
      }
    }
    return builder.build();
  }

  private static boolean dataRequired(QueryIntent intent) {
    if (intent.getValuePredicateCapability() != ValuePredicateCapability.NONE
        || (intent.isTimeColumn() && !intent.getTimeRanges().isEmpty())) {
      return true;
    }
    switch (intent.getAggregation()) {
      case COUNT:
        return false;
      case SUM:
      case AVG:
      case MIN:
      case MAX:
        return true;
      case NONE:
        return intent.isProjected();
      default:
        throw new IllegalStateException();
    }
  }

  private static FallbackReason fallbackReason(
      AuthenticatedSegmentContainer container, QueryIntent intent) {
    if (!intent.isFeatureEnabled()) {
      return FallbackReason.FEATURE_DISABLED;
    }
    if (!intent.isAuthenticatedSegmentFormat()) {
      return FallbackReason.LEGACY_FILE;
    }
    if (intent.isStrictLeakageMode() && container.getLeakageMode() != LeakageMode.STRICT) {
      return FallbackReason.LEAKAGE_POLICY_MISMATCH;
    }
    if (containsWholePage(container.getDirectory())
        || intent.getOuterCompressionMode() == OuterCompressionMode.WHOLE_PAGE_AUTHENTICATED) {
      return FallbackReason.CROSS_SEGMENT_OUTER_COMPRESSION;
    }
    if (intent.getValuePredicateCapability() == ValuePredicateCapability.MATERIALIZATION_REQUIRED) {
      return FallbackReason.OPERATOR_REQUIRES_MATERIALIZATION;
    }
    return FallbackReason.NONE;
  }

  private static boolean containsWholePage(SegmentDirectory directory) {
    for (SegmentDirectory.Entry entry : directory.getEntries()) {
      if (entry.getDescriptor().getSegmentKind() == SegmentKind.WHOLE_PAGE) {
        return true;
      }
    }
    return false;
  }

  private static boolean isHardFallback(FallbackReason fallback) {
    return fallback != FallbackReason.NONE
        && fallback != FallbackReason.OPERATOR_REQUIRES_MATERIALIZATION;
  }

  private static List<QueryRequirement.LogicalRange> candidateRows(
      SegmentDirectory directory, QueryIntent intent) {
    if (intent.isEmptyLogicalSelection()) {
      return Collections.emptyList();
    }
    long pageStart = directory.getLogicalStart();
    long pageEnd = Math.addExact(pageStart, Integer.toUnsignedLong(directory.getLogicalCount()));
    List<QueryRequirement.LogicalRange> requested = intent.getLogicalRanges();
    List<QueryRequirement.LogicalRange> expanded = new ArrayList<>();
    if (requested.isEmpty()) {
      if (pageStart < pageEnd) {
        expanded.add(new QueryRequirement.LogicalRange(pageStart, pageEnd));
      }
    } else {
      for (QueryRequirement.LogicalRange range : requested) {
        long start = subtractFloorZero(range.getStartInclusive(), intent.getWindowPreceding());
        long end = addSaturated(range.getEndExclusive(), intent.getWindowFollowing());
        start = Math.max(start, pageStart);
        end = Math.min(end, pageEnd);
        if (start < end) {
          expanded.add(new QueryRequirement.LogicalRange(start, end));
        }
      }
    }
    List<QueryRequirement.LogicalRange> normalized = normalize(expanded);
    List<QueryRequirement.LogicalRange> deletions = new ArrayList<>();
    for (QueryRequirement.LogicalRange deletion : intent.getDeletionRanges()) {
      long start = Math.max(pageStart, deletion.getStartInclusive());
      long end = Math.min(pageEnd, deletion.getEndExclusive());
      if (start < end) {
        deletions.add(new QueryRequirement.LogicalRange(start, end));
      }
    }
    return subtract(normalized, normalize(deletions));
  }

  static List<QueryRequirement.LogicalRange> paginate(
      List<QueryRequirement.LogicalRange> ranges, long offset, long limit, ScanOrder order) {
    if (ranges == null || offset < 0 || limit < 0 || order == null) {
      malformed();
    }
    if (limit == 0 || ranges.isEmpty()) {
      return Collections.emptyList();
    }
    long remainingOffset = offset;
    long remainingLimit = limit;
    List<QueryRequirement.LogicalRange> selected = new ArrayList<>();
    if (order == ScanOrder.ASCENDING) {
      for (QueryRequirement.LogicalRange range : ranges) {
        long length = range.getEndExclusive() - range.getStartInclusive();
        if (remainingOffset >= length) {
          remainingOffset -= length;
          continue;
        }
        long start = range.getStartInclusive() + remainingOffset;
        long take = Math.min(range.getEndExclusive() - start, remainingLimit);
        if (take > 0) {
          selected.add(new QueryRequirement.LogicalRange(start, start + take));
          remainingLimit -= take;
        }
        remainingOffset = 0;
        if (remainingLimit == 0) {
          break;
        }
      }
    } else {
      for (int index = ranges.size() - 1; index >= 0; index--) {
        QueryRequirement.LogicalRange range = ranges.get(index);
        long length = range.getEndExclusive() - range.getStartInclusive();
        if (remainingOffset >= length) {
          remainingOffset -= length;
          continue;
        }
        long end = range.getEndExclusive() - remainingOffset;
        long take = Math.min(end - range.getStartInclusive(), remainingLimit);
        if (take > 0) {
          selected.add(new QueryRequirement.LogicalRange(end - take, end));
          remainingLimit -= take;
        }
        remainingOffset = 0;
        if (remainingLimit == 0) {
          break;
        }
      }
      Collections.reverse(selected);
    }
    return Collections.unmodifiableList(selected);
  }

  private static List<QueryRequirement.LogicalRange> normalize(
      List<QueryRequirement.LogicalRange> ranges) {
    if (ranges.isEmpty()) {
      return Collections.emptyList();
    }
    List<QueryRequirement.LogicalRange> sorted = new ArrayList<>(ranges);
    sorted.sort(Comparator.comparingLong(QueryRequirement.LogicalRange::getStartInclusive));
    List<QueryRequirement.LogicalRange> merged = new ArrayList<>();
    long start = sorted.get(0).getStartInclusive();
    long end = sorted.get(0).getEndExclusive();
    for (int i = 1; i < sorted.size(); i++) {
      QueryRequirement.LogicalRange next = sorted.get(i);
      if (next.getStartInclusive() <= end) {
        end = Math.max(end, next.getEndExclusive());
      } else {
        merged.add(new QueryRequirement.LogicalRange(start, end));
        start = next.getStartInclusive();
        end = next.getEndExclusive();
      }
    }
    merged.add(new QueryRequirement.LogicalRange(start, end));
    return Collections.unmodifiableList(merged);
  }

  private static List<QueryRequirement.LogicalRange> subtract(
      List<QueryRequirement.LogicalRange> ranges, List<QueryRequirement.LogicalRange> deletions) {
    if (ranges.isEmpty() || deletions.isEmpty()) {
      return ranges;
    }
    List<QueryRequirement.LogicalRange> result = new ArrayList<>();
    int deletionIndex = 0;
    for (QueryRequirement.LogicalRange range : ranges) {
      long cursor = range.getStartInclusive();
      while (deletionIndex < deletions.size()
          && deletions.get(deletionIndex).getEndExclusive() <= cursor) {
        deletionIndex++;
      }
      int current = deletionIndex;
      while (current < deletions.size()
          && deletions.get(current).getStartInclusive() < range.getEndExclusive()) {
        QueryRequirement.LogicalRange deletion = deletions.get(current);
        if (deletion.getStartInclusive() > cursor) {
          result.add(
              new QueryRequirement.LogicalRange(
                  cursor, Math.min(deletion.getStartInclusive(), range.getEndExclusive())));
        }
        cursor = Math.max(cursor, deletion.getEndExclusive());
        if (cursor >= range.getEndExclusive()) {
          break;
        }
        current++;
      }
      if (cursor < range.getEndExclusive()) {
        result.add(new QueryRequirement.LogicalRange(cursor, range.getEndExclusive()));
      }
    }
    return Collections.unmodifiableList(result);
  }

  private static long subtractFloorZero(long value, int amount) {
    return value < amount ? 0 : value - amount;
  }

  private static long addSaturated(long value, int amount) {
    return value > Long.MAX_VALUE - amount ? Long.MAX_VALUE : value + amount;
  }

  private static void malformed() {
    throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
  }
}
