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

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** Immutable bridge from physical-query semantics to a lower-level authenticated selection. */
public final class QueryPlan {

  public enum Phase {
    EMPTY,
    ALIGNED_BITMAP,
    METADATA_ONLY,
    DATA
  }

  public enum FallbackReason {
    NONE,
    FEATURE_DISABLED,
    LEGACY_FILE,
    CROSS_SEGMENT_OUTER_COMPRESSION,
    OPERATOR_REQUIRES_MATERIALIZATION,
    LEAKAGE_POLICY_MISMATCH
  }

  private final Phase phase;
  private final FallbackReason fallbackReason;
  private final QueryRequirement selectionRequirement;
  private final List<QueryRequirement.LogicalRange> rowRanges;
  private final List<QueryRequirement.LogicalRange> valueRanges;
  private final boolean paginationPending;
  private final long candidateRowCount;
  private final long matchedRowCountBeforePagination;
  private final long paginationOffsetConsumed;

  QueryPlan(
      Phase phase,
      FallbackReason fallbackReason,
      QueryRequirement selectionRequirement,
      List<QueryRequirement.LogicalRange> rowRanges,
      List<QueryRequirement.LogicalRange> valueRanges,
      boolean paginationPending,
      long matchedRowCountBeforePagination,
      long paginationOffsetConsumed) {
    this.phase = phase;
    this.fallbackReason = fallbackReason;
    this.selectionRequirement = selectionRequirement;
    this.rowRanges = immutableCopy(rowRanges);
    this.valueRanges = immutableCopy(valueRanges);
    this.paginationPending = paginationPending;
    candidateRowCount = count(rowRanges);
    if (matchedRowCountBeforePagination < 0
        || paginationOffsetConsumed < 0
        || paginationOffsetConsumed > matchedRowCountBeforePagination) {
      throw new IllegalArgumentException();
    }
    this.matchedRowCountBeforePagination = matchedRowCountBeforePagination;
    this.paginationOffsetConsumed = paginationOffsetConsumed;
  }

  public Phase getPhase() {
    return phase;
  }

  public FallbackReason getFallbackReason() {
    return fallbackReason;
  }

  public boolean requiresWholePageFallback() {
    return fallbackReason == FallbackReason.FEATURE_DISABLED
        || fallbackReason == FallbackReason.LEGACY_FILE
        || fallbackReason == FallbackReason.CROSS_SEGMENT_OUTER_COMPRESSION
        || fallbackReason == FallbackReason.LEAKAGE_POLICY_MISMATCH;
  }

  public QueryRequirement getSelectionRequirement() {
    return selectionRequirement;
  }

  public List<QueryRequirement.LogicalRange> getRowRanges() {
    return rowRanges;
  }

  /** Exact value-domain ranges; for non-aligned pages these equal {@link #getRowRanges()}. */
  public List<QueryRequirement.LogicalRange> getValueRanges() {
    return valueRanges;
  }

  public boolean isPaginationPending() {
    return paginationPending;
  }

  public long getCandidateRowCount() {
    return candidateRowCount;
  }

  /** Rows matching page visibility before a page-local OFFSET/LIMIT is applied. */
  public long getMatchedRowCountBeforePagination() {
    return matchedRowCountBeforePagination;
  }

  /** Number of matching rows consumed from OFFSET while resolving this page. */
  public long getPaginationOffsetConsumed() {
    return paginationOffsetConsumed;
  }

  private static List<QueryRequirement.LogicalRange> immutableCopy(
      List<QueryRequirement.LogicalRange> ranges) {
    return Collections.unmodifiableList(new ArrayList<>(ranges));
  }

  private static long count(List<QueryRequirement.LogicalRange> ranges) {
    long count = 0;
    for (QueryRequirement.LogicalRange range : ranges) {
      count = Math.addExact(count, range.getEndExclusive() - range.getStartInclusive());
    }
    return count;
  }
}
