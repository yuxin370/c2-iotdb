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

import org.apache.tsfile.block.column.Column;
import org.apache.tsfile.encoding.segment.QueryIntent.Aggregation;
import org.apache.tsfile.encoding.segment.QueryIntent.ScanOrder;
import org.apache.tsfile.encoding.segment.QueryIntent.ValuePredicateCapability;
import org.apache.tsfile.encoding.segment.QueryPlan.Phase;
import org.apache.tsfile.encrypt.segment.AuthenticatedSegmentContainer;
import org.apache.tsfile.encrypt.segment.AuthenticatedSegmentSelector;
import org.apache.tsfile.encrypt.segment.FileCryptoContext;
import org.apache.tsfile.encrypt.segment.QueryRequirement;
import org.apache.tsfile.encrypt.segment.SecureFormatError;
import org.apache.tsfile.encrypt.segment.SecureFormatException;
import org.apache.tsfile.encrypt.segment.SecureTelemetry;
import org.apache.tsfile.encrypt.segment.SegmentDescriptor;
import org.apache.tsfile.encrypt.segment.SegmentDirectory;
import org.apache.tsfile.encrypt.segment.SegmentKind;
import org.apache.tsfile.encrypt.segment.SegmentSelection;
import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.read.common.block.column.NullColumn;
import org.apache.tsfile.read.common.block.column.SegmentedColumnBuilder;
import org.apache.tsfile.read.filter.basic.EncodedColumnFilterUtils;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** Transactional page-query bridge: either a complete authenticated result is returned or none. */
public final class AuthenticatedPageQueryExecutor {

  private final AuthenticatedEncodingPageCodec pageCodec;
  private final AuthenticatedSegmentSelector selector = new AuthenticatedSegmentSelector();
  private final QueryRequirementExtractor extractor = new QueryRequirementExtractor();
  private final SecureTelemetry telemetry;

  public AuthenticatedPageQueryExecutor(FileCryptoContext context) {
    this(context, SecureTelemetry.NONE);
  }

  public AuthenticatedPageQueryExecutor(FileCryptoContext context, SecureTelemetry telemetry) {
    if (context == null || telemetry == null) {
      malformed();
    }
    pageCodec = new AuthenticatedEncodingPageCodec(context);
    this.telemetry = telemetry;
  }

  public QueryResult execute(
      AuthenticatedSegmentContainer container,
      QueryIntent intent,
      EncodingSegmentAdapter adapter,
      TSDataType dataType)
      throws IOException {
    if (container == null || intent == null || adapter == null || dataType == null) {
      malformed();
    }
    QueryPlan initial = extractor.extract(container, intent);
    if (initial.requiresWholePageFallback()) {
      telemetry.record(
          SecureTelemetry.Event.QUERY_FALLBACK,
          1,
          container.getDirectory().getCiphertextAreaLength());
      return QueryResult.fallback(initial, container.getDirectory().getCiphertextAreaLength());
    }

    try (VerifiedDependencySet dependencies = new VerifiedDependencySet()) {
      AlignedBitmapIndex bitmap = null;
      QueryPlan plan = initial;
      if (plan.getPhase() == Phase.ALIGNED_BITMAP) {
        SegmentSelection bitmapSelection =
            selector.select(container.getDirectory(), plan.getSelectionRequirement());
        pageCodec.openDependencyInto(
            container, bitmapSelection, SegmentKind.ALIGNED_BITMAP, dependencies);
        bitmap = AlignedBitmapIndex.parse(dependencies.requireKind(SegmentKind.ALIGNED_BITMAP));
        if (bitmap.getRowCount() != container.getDirectory().getLogicalCount()) {
          malformed();
        }
        plan = extractor.resolveAligned(plan, bitmap, intent);
      }

      if (plan.getFallbackReason() == QueryPlan.FallbackReason.OPERATOR_REQUIRES_MATERIALIZATION) {
        telemetry.record(
            SecureTelemetry.Event.QUERY_FALLBACK,
            1,
            container.getDirectory().getCiphertextAreaLength());
      }

      QueryResult result;
      if (plan.getPhase() == Phase.EMPTY) {
        result = emptyResult(plan, intent, dataType);
      } else if (plan.getPhase() == Phase.METADATA_ONLY) {
        result = metadataResult(plan, intent, dataType, bitmap);
      } else {
        SegmentSelection selection =
            selector.select(container.getDirectory(), plan.getSelectionRequirement());
        Column opened =
            pageCodec.openColumns(container, selection, adapter, dataType, dependencies);
        CroppedData valueData = cropData(opened, selection, plan.getValueRanges(), dataType);
        CroppedData candidate =
            intent.isAligned()
                ? rehydrateAligned(valueData, plan.getRowRanges(), bitmap, dataType)
                : valueData;
        result = finishData(plan, intent, candidate, selection);
      }
      result =
          result.withAvailableCiphertextBytes(container.getDirectory().getCiphertextAreaLength());
      telemetry.record(
          SecureTelemetry.Event.QUERY_COMMITTED, 1, result.getAuthenticatedCiphertextBytes());
      return result;
    } catch (IOException | RuntimeException e) {
      telemetry.record(SecureTelemetry.Event.QUERY_ABORTED, 1, 0);
      throw e;
    }
  }

  /**
   * Executes a time page followed by its value page without exposing an intermediate time result.
   * The exact authenticated time positions are converted to value-page ranges internally.
   */
  public PairedQueryResult executePaired(
      AuthenticatedSegmentContainer timeContainer,
      QueryIntent timeIntent,
      EncodingSegmentAdapter timeAdapter,
      AuthenticatedSegmentContainer valueContainer,
      QueryIntent valueIntent,
      EncodingSegmentAdapter valueAdapter,
      TSDataType valueDataType)
      throws IOException {
    long availableCiphertextBytes = availableCiphertextBytes(timeContainer, valueContainer);
    if (timeContainer == null
        || timeIntent == null
        || timeAdapter == null
        || valueContainer == null
        || valueIntent == null
        || valueAdapter == null
        || valueDataType == null
        || !timeIntent.isTimeColumn()
        || timeIntent.getAggregation() != Aggregation.NONE
        || timeIntent.getOffset() != 0
        || timeIntent.getLimit() != Long.MAX_VALUE) {
      malformed();
    }
    try {
      QueryResult time = execute(timeContainer, timeIntent, timeAdapter, TSDataType.TIMESTAMP);
      if (!time.isCommitted()) {
        return PairedQueryResult.fallback(time.getPlan(), availableCiphertextBytes);
      }
      QueryIntent restrictedValue =
          valueIntent.restrictToLogicalPositions(time.getLogicalPositions());
      QueryResult value = execute(valueContainer, restrictedValue, valueAdapter, valueDataType);
      if (!value.isCommitted()) {
        return PairedQueryResult.fallback(value.getPlan(), availableCiphertextBytes);
      }
      Column matchedTime =
          value.getLogicalPositions().length == 0
              ? null
              : selectMatchingTime(time, value.getLogicalPositions());
      long authenticatedCiphertextBytes =
          Math.addExact(
              time.getAuthenticatedCiphertextBytes(), value.getAuthenticatedCiphertextBytes());
      PairedQueryResult result =
          PairedQueryResult.committed(
              value, matchedTime, authenticatedCiphertextBytes, availableCiphertextBytes);
      telemetry.record(
          SecureTelemetry.Event.PAIRED_QUERY_COMMITTED, 1, authenticatedCiphertextBytes);
      return result;
    } catch (IOException | RuntimeException e) {
      telemetry.record(SecureTelemetry.Event.PAIRED_QUERY_ABORTED, 1, 0);
      throw e;
    }
  }

  private static long availableCiphertextBytes(
      AuthenticatedSegmentContainer first, AuthenticatedSegmentContainer second) {
    if (first == null || second == null) {
      malformed();
    }
    return Math.addExact(
        first.getDirectory().getCiphertextAreaLength(),
        second.getDirectory().getCiphertextAreaLength());
  }

  private static Column selectMatchingTime(QueryResult time, long[] valuePositions) {
    if (!time.hasColumn()) {
      malformed();
    }
    long[] timePositions = time.getLogicalPositions();
    Map<Long, Integer> timeIndex = new HashMap<>();
    for (int i = 0; i < timePositions.length; i++) {
      if (timeIndex.put(timePositions[i], i) != null) {
        malformed();
      }
    }
    int[] positions = new int[valuePositions.length];
    for (int i = 0; i < valuePositions.length; i++) {
      Integer position = timeIndex.get(valuePositions[i]);
      if (position == null) {
        malformed();
      }
      positions[i] = position;
    }
    return time.getColumn().getPositions(positions, 0, positions.length);
  }

  private static QueryResult emptyResult(QueryPlan plan, QueryIntent intent, TSDataType dataType) {
    Column column =
        intent.isProjected() && intent.getAggregation() == Aggregation.NONE
            ? NullColumn.create(dataType, 0)
            : null;
    return QueryResult.committed(plan, column, new long[0], 0, null, 0);
  }

  private static QueryResult metadataResult(
      QueryPlan plan, QueryIntent intent, TSDataType dataType, AlignedBitmapIndex bitmap) {
    if (intent.getAggregation() == Aggregation.COUNT) {
      long count =
          intent.isAligned()
              ? countAlignedNonNull(plan.getRowRanges(), bitmap)
              : plan.getCandidateRowCount();
      return QueryResult.committed(plan, null, new long[0], count, null, 0);
    }
    long[] logicalPositions = positions(plan.getRowRanges());
    Column column = null;
    if (intent.isProjected()) {
      if (!intent.isAligned() || !plan.getValueRanges().isEmpty()) {
        throw new IllegalStateException("Data-bearing metadata plan");
      }
      column = NullColumn.create(dataType, logicalPositions.length);
      if (intent.getScanOrder() == ScanOrder.DESCENDING) {
        reverse(logicalPositions);
      }
    }
    return QueryResult.committed(plan, column, logicalPositions, logicalPositions.length, null, 0);
  }

  private static QueryResult finishData(
      QueryPlan plan, QueryIntent intent, CroppedData candidate, SegmentSelection selection) {
    int positionCount = candidate.column.getPositionCount();
    boolean[] selected = new boolean[positionCount];
    Arrays.fill(selected, true);

    if (intent.isTimeColumn() && !intent.getTimeRanges().isEmpty()) {
      if (candidate.column.getDataType() != TSDataType.INT64
          && candidate.column.getDataType() != TSDataType.TIMESTAMP) {
        malformed();
      }
      for (int i = 0; i < positionCount; i++) {
        selected[i] = matchesTime(candidate.column.getLong(i), intent.getTimeRanges());
      }
    }
    if (intent.getValuePredicateCapability() == ValuePredicateCapability.ENCODED_COLUMN) {
      selected =
          EncodedColumnFilterUtils.satisfy(candidate.column, selected, intent.getValuePredicate());
    } else if (intent.getValuePredicateCapability()
        == ValuePredicateCapability.MATERIALIZATION_REQUIRED) {
      for (int i = 0; i < positionCount; i++) {
        selected[i] =
            selected[i]
                && !candidate.column.isNull(i)
                && intent.getValuePredicate().test(candidate.column, i);
      }
    }

    long offset = plan.isPaginationPending() ? intent.getOffset() : 0;
    long limit = plan.isPaginationPending() ? intent.getLimit() : Long.MAX_VALUE;
    int[] resultIndexes = selectedIndexes(selected, intent.getScanOrder(), offset, limit);
    long[] logicalPositions = new long[resultIndexes.length];
    for (int i = 0; i < resultIndexes.length; i++) {
      logicalPositions[i] = candidate.logicalPositions[resultIndexes[i]];
    }

    long resultCount;
    if (intent.getAggregation() == Aggregation.COUNT) {
      resultCount = 0;
      for (int index : resultIndexes) {
        if (!candidate.column.isNull(index)) {
          resultCount++;
        }
      }
    } else {
      resultCount = resultIndexes.length;
    }

    Column resultColumn = null;
    if (intent.getAggregation() != Aggregation.COUNT
        && (intent.isProjected() || intent.getAggregation() != Aggregation.NONE)) {
      if (isIdentitySelection(resultIndexes, positionCount)) {
        resultColumn = candidate.column;
      } else {
        resultColumn = candidate.column.getPositions(resultIndexes, 0, resultIndexes.length);
      }
    }
    return QueryResult.committed(
        plan, resultColumn, logicalPositions, resultCount, selection, selectedBytes(selection));
  }

  private static CroppedData cropData(
      Column opened,
      SegmentSelection selection,
      List<QueryRequirement.LogicalRange> exactRanges,
      TSDataType dataType) {
    int openedOffset = 0;
    List<Integer> sourcePositions = new ArrayList<>();
    List<Long> logicalPositions = new ArrayList<>();
    for (SegmentDirectory.Entry entry : selection.getSelectedEntries()) {
      SegmentDescriptor descriptor = entry.getDescriptor();
      if (!isDataSegment(descriptor.getSegmentKind())) {
        continue;
      }
      long segmentStart = descriptor.getLogicalStart();
      long segmentEnd = Math.addExact(segmentStart, descriptor.getLogicalCount());
      for (QueryRequirement.LogicalRange range : exactRanges) {
        long start = Math.max(segmentStart, range.getStartInclusive());
        long end = Math.min(segmentEnd, range.getEndExclusive());
        for (long logical = start; logical < end; logical++) {
          sourcePositions.add(Math.addExact(openedOffset, Math.toIntExact(logical - segmentStart)));
          logicalPositions.add(logical);
        }
      }
      openedOffset = Math.addExact(openedOffset, descriptor.getLogicalCount());
    }
    if (openedOffset != opened.getPositionCount()) {
      malformed();
    }
    int[] positions = new int[sourcePositions.size()];
    long[] logical = new long[logicalPositions.size()];
    for (int i = 0; i < positions.length; i++) {
      positions[i] = sourcePositions.get(i);
      logical[i] = logicalPositions.get(i);
    }
    Column cropped =
        positions.length == 0
            ? NullColumn.create(dataType, 0)
            : opened.getPositions(positions, 0, positions.length);
    return new CroppedData(cropped, logical);
  }

  private static CroppedData rehydrateAligned(
      CroppedData values,
      List<QueryRequirement.LogicalRange> rowRanges,
      AlignedBitmapIndex bitmap,
      TSDataType dataType) {
    if (bitmap == null) {
      malformed();
    }
    int rowCount = Math.toIntExact(count(rowRanges));
    long[] rows = new long[rowCount];
    SegmentedColumnBuilder builder = new SegmentedColumnBuilder(null, rowCount, dataType);
    int rowOutput = 0;
    int valueInput = 0;
    for (QueryRequirement.LogicalRange range : rowRanges) {
      for (long rowValue = range.getStartInclusive(); rowValue < range.getEndExclusive(); ) {
        int row = Math.toIntExact(rowValue);
        boolean isNull = bitmap.isNull(row);
        long runEnd = rowValue + 1;
        while (runEnd < range.getEndExclusive()
            && bitmap.isNull(Math.toIntExact(runEnd)) == isNull) {
          runEnd++;
        }
        int runLength = Math.toIntExact(runEnd - rowValue);
        for (int i = 0; i < runLength; i++) {
          rows[rowOutput++] = rowValue + i;
        }
        if (isNull) {
          builder.appendNulls(runLength);
        } else {
          for (int i = 0; i < runLength; i++) {
            int expectedOrdinal = bitmap.valueOrdinalBefore(row + i);
            if (valueInput + i >= values.logicalPositions.length
                || values.logicalPositions[valueInput + i] != expectedOrdinal) {
              malformed();
            }
          }
          builder.appendRange(values.column, valueInput, runLength);
          valueInput += runLength;
        }
        rowValue = runEnd;
      }
    }
    if (valueInput != values.column.getPositionCount() || rowOutput != rowCount) {
      malformed();
    }
    return new CroppedData(builder.build(), rows);
  }

  private static int[] selectedIndexes(
      boolean[] selected, ScanOrder order, long offset, long limit) {
    if (limit == 0) {
      return new int[0];
    }
    List<Integer> indexes = new ArrayList<>();
    long skipped = 0;
    if (order == ScanOrder.ASCENDING) {
      for (int i = 0; i < selected.length && indexes.size() < limit; i++) {
        if (!selected[i]) {
          continue;
        }
        if (skipped++ < offset) {
          continue;
        }
        indexes.add(i);
      }
    } else {
      for (int i = selected.length - 1; i >= 0 && indexes.size() < limit; i--) {
        if (!selected[i]) {
          continue;
        }
        if (skipped++ < offset) {
          continue;
        }
        indexes.add(i);
      }
    }
    int[] result = new int[indexes.size()];
    for (int i = 0; i < result.length; i++) {
      result[i] = indexes.get(i);
    }
    return result;
  }

  private static boolean matchesTime(long timestamp, List<QueryRequirement.TimeRange> ranges) {
    for (QueryRequirement.TimeRange range : ranges) {
      if (timestamp >= range.getMinimumInclusive() && timestamp <= range.getMaximumInclusive()) {
        return true;
      }
    }
    return false;
  }

  private static boolean isIdentitySelection(int[] indexes, int positionCount) {
    if (indexes.length != positionCount) {
      return false;
    }
    for (int i = 0; i < indexes.length; i++) {
      if (indexes[i] != i) {
        return false;
      }
    }
    return true;
  }

  private static long countAlignedNonNull(
      List<QueryRequirement.LogicalRange> ranges, AlignedBitmapIndex bitmap) {
    if (bitmap == null) {
      malformed();
    }
    long count = 0;
    for (QueryRequirement.LogicalRange range : ranges) {
      AlignedBitmapIndex.ValueRange values =
          bitmap.mapRange(
              Math.toIntExact(range.getStartInclusive()), Math.toIntExact(range.getEndExclusive()));
      count = Math.addExact(count, values.getCount());
    }
    return count;
  }

  private static long[] positions(List<QueryRequirement.LogicalRange> ranges) {
    long[] result = new long[Math.toIntExact(count(ranges))];
    int index = 0;
    for (QueryRequirement.LogicalRange range : ranges) {
      for (long position = range.getStartInclusive();
          position < range.getEndExclusive();
          position++) {
        result[index++] = position;
      }
    }
    return result;
  }

  private static long count(List<QueryRequirement.LogicalRange> ranges) {
    long count = 0;
    for (QueryRequirement.LogicalRange range : ranges) {
      count = Math.addExact(count, range.getEndExclusive() - range.getStartInclusive());
    }
    return count;
  }

  private static long selectedBytes(SegmentSelection selection) {
    long bytes = 0;
    for (SegmentSelection.PhysicalRange range : selection.getPhysicalRanges()) {
      bytes = Math.addExact(bytes, range.getEndExclusive() - range.getStartInclusive());
    }
    return bytes;
  }

  private static boolean isDataSegment(SegmentKind kind) {
    return kind == SegmentKind.WHOLE_PAGE
        || kind == SegmentKind.RLE_RUNS
        || kind == SegmentKind.DICT_IDS
        || kind == SegmentKind.TS2DIFF_PACKS;
  }

  private static void reverse(long[] values) {
    for (int left = 0, right = values.length - 1; left < right; left++, right--) {
      long temporary = values[left];
      values[left] = values[right];
      values[right] = temporary;
    }
  }

  private static void malformed() {
    throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
  }

  private static final class CroppedData {
    private final Column column;
    private final long[] logicalPositions;

    private CroppedData(Column column, long[] logicalPositions) {
      if (column.getPositionCount() != logicalPositions.length) {
        malformed();
      }
      this.column = column;
      this.logicalPositions = logicalPositions;
    }
  }

  public static final class QueryResult {
    private final QueryPlan plan;
    private final Column column;
    private final long[] logicalPositions;
    private final long count;
    private final SegmentSelection selection;
    private final long authenticatedCiphertextBytes;
    private final long availableCiphertextBytes;
    private final boolean committed;

    private QueryResult(
        QueryPlan plan,
        Column column,
        long[] logicalPositions,
        long count,
        SegmentSelection selection,
        long authenticatedCiphertextBytes,
        long availableCiphertextBytes,
        boolean committed) {
      this.plan = plan;
      this.column = column;
      this.logicalPositions = Arrays.copyOf(logicalPositions, logicalPositions.length);
      this.count = count;
      this.selection = selection;
      this.authenticatedCiphertextBytes = authenticatedCiphertextBytes;
      this.availableCiphertextBytes = availableCiphertextBytes;
      this.committed = committed;
    }

    private static QueryResult committed(
        QueryPlan plan,
        Column column,
        long[] positions,
        long count,
        SegmentSelection selection,
        long bytes) {
      return new QueryResult(plan, column, positions, count, selection, bytes, 0, true);
    }

    private static QueryResult fallback(QueryPlan plan, long availableCiphertextBytes) {
      return new QueryResult(plan, null, new long[0], 0, null, 0, availableCiphertextBytes, false);
    }

    private QueryResult withAvailableCiphertextBytes(long availableCiphertextBytes) {
      return new QueryResult(
          plan,
          column,
          logicalPositions,
          count,
          selection,
          authenticatedCiphertextBytes,
          availableCiphertextBytes,
          committed);
    }

    public QueryPlan getPlan() {
      return plan;
    }

    public boolean isCommitted() {
      return committed;
    }

    public boolean hasColumn() {
      return column != null;
    }

    public Column getColumn() {
      if (column == null) {
        throw new IllegalStateException("Query result has no column");
      }
      return column;
    }

    public long[] getLogicalPositions() {
      return Arrays.copyOf(logicalPositions, logicalPositions.length);
    }

    public long getCount() {
      return count;
    }

    public SegmentSelection getSelection() {
      return selection;
    }

    public long getAuthenticatedCiphertextBytes() {
      return authenticatedCiphertextBytes;
    }

    public long getAvailableCiphertextBytes() {
      return availableCiphertextBytes;
    }
  }

  /** A query-level atomic time/value result. */
  public static final class PairedQueryResult {
    private final QueryResult valueResult;
    private final Column timeColumn;
    private final QueryPlan fallbackPlan;
    private final long authenticatedCiphertextBytes;
    private final long availableCiphertextBytes;

    private PairedQueryResult(
        QueryResult valueResult,
        Column timeColumn,
        QueryPlan fallbackPlan,
        long authenticatedCiphertextBytes,
        long availableCiphertextBytes) {
      this.valueResult = valueResult;
      this.timeColumn = timeColumn;
      this.fallbackPlan = fallbackPlan;
      this.authenticatedCiphertextBytes = authenticatedCiphertextBytes;
      this.availableCiphertextBytes = availableCiphertextBytes;
    }

    private static PairedQueryResult committed(
        QueryResult valueResult,
        Column timeColumn,
        long authenticatedCiphertextBytes,
        long availableCiphertextBytes) {
      return new PairedQueryResult(
          valueResult, timeColumn, null, authenticatedCiphertextBytes, availableCiphertextBytes);
    }

    private static PairedQueryResult fallback(
        QueryPlan fallbackPlan, long availableCiphertextBytes) {
      return new PairedQueryResult(null, null, fallbackPlan, 0, availableCiphertextBytes);
    }

    public boolean isCommitted() {
      return valueResult != null;
    }

    public QueryPlan getFallbackPlan() {
      return fallbackPlan;
    }

    public long[] getLogicalPositions() {
      ensureCommitted();
      return valueResult.getLogicalPositions();
    }

    public boolean hasTimeColumn() {
      return timeColumn != null;
    }

    public Column getTimeColumn() {
      ensureCommitted();
      if (timeColumn == null) {
        throw new IllegalStateException("Paired result has no time column");
      }
      return timeColumn;
    }

    public boolean hasValueColumn() {
      return isCommitted() && valueResult.hasColumn();
    }

    public Column getValueColumn() {
      ensureCommitted();
      return valueResult.getColumn();
    }

    public long getCount() {
      ensureCommitted();
      return valueResult.getCount();
    }

    public long getAuthenticatedCiphertextBytes() {
      return authenticatedCiphertextBytes;
    }

    public long getAvailableCiphertextBytes() {
      return availableCiphertextBytes;
    }

    private void ensureCommitted() {
      if (!isCommitted()) {
        throw new IllegalStateException("Paired query requires fallback");
      }
    }
  }
}
