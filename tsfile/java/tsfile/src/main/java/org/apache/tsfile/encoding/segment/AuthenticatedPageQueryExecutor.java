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
import org.apache.tsfile.encrypt.segment.AuthenticatedQueryExecutionMode;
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
import org.apache.tsfile.read.common.block.column.SegmentedColumn;
import org.apache.tsfile.read.common.block.column.SegmentedColumnBuilder;
import org.apache.tsfile.read.filter.basic.EncodedColumnFilterUtils;
import org.apache.tsfile.read.telemetry.QueryExecutionTelemetry;
import org.apache.tsfile.utils.BitMap;

import java.io.IOException;
import java.util.List;

/** Transactional page-query bridge: either a complete authenticated result is returned or none. */
public final class AuthenticatedPageQueryExecutor {

  @FunctionalInterface
  public interface SelectionLoader {
    void load(SegmentSelection selection) throws IOException;
  }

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
    return executeInternal(
        container,
        intent,
        adapter,
        dataType,
        selection -> {},
        AuthenticatedQueryExecutionMode.SEGMENT_AEAD_SELECTIVE,
        QueryExecutionTelemetry.NONE);
  }

  /** Executes a stored page with its authenticated uncompressed length. */
  public QueryResult executeStoredPage(
      AuthenticatedSegmentContainer container,
      QueryIntent intent,
      EncodingSegmentAdapter adapter,
      TSDataType dataType,
      int uncompressedSize)
      throws IOException {
    if (container.getDirectory().getEntries().size() == 1
        && container.getDirectory().getEntries().get(0).getDescriptor().getSegmentKind()
            == SegmentKind.WHOLE_PAGE) {
      try (VerifiedWholePage page =
          pageCodec.openWholePage(container, uncompressedSize, QueryExecutionTelemetry.NONE)) {
        return executeWholePage(
            container, page, intent, dataType, selector.selectAll(container.getDirectory()));
      }
    }
    return execute(container, intent, adapter, dataType);
  }

  /** Plans against an authenticated directory and loads only each dependency-closed selection. */
  public QueryResult executeSelective(
      AuthenticatedSegmentContainer container,
      QueryIntent intent,
      EncodingSegmentAdapter adapter,
      TSDataType dataType,
      SelectionLoader loader)
      throws IOException {
    if (loader == null) {
      malformed();
    }
    return executeSegmented(
        container,
        intent,
        adapter,
        dataType,
        loader,
        AuthenticatedQueryExecutionMode.SEGMENT_AEAD_SELECTIVE,
        QueryExecutionTelemetry.NONE);
  }

  /** Executes one of the two same-layout segment read policies. */
  public QueryResult executeSegmented(
      AuthenticatedSegmentContainer container,
      QueryIntent intent,
      EncodingSegmentAdapter adapter,
      TSDataType dataType,
      SelectionLoader loader,
      AuthenticatedQueryExecutionMode executionMode,
      QueryExecutionTelemetry queryTelemetry)
      throws IOException {
    if (loader == null
        || queryTelemetry == null
        || (executionMode != AuthenticatedQueryExecutionMode.SEGMENT_AEAD_ALL
            && executionMode != AuthenticatedQueryExecutionMode.SEGMENT_AEAD_SELECTIVE)) {
      malformed();
    }
    return executeInternal(
        container, intent, adapter, dataType, loader, executionMode, queryTelemetry);
  }

  private QueryResult executeInternal(
      AuthenticatedSegmentContainer container,
      QueryIntent intent,
      EncodingSegmentAdapter adapter,
      TSDataType dataType,
      SelectionLoader loader,
      AuthenticatedQueryExecutionMode executionMode,
      QueryExecutionTelemetry queryTelemetry)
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
      SegmentSelection bitmapSelection = null;
      QueryPlan plan = initial;
      if (plan.getPhase() == Phase.ALIGNED_BITMAP) {
        bitmapSelection =
            select(container.getDirectory(), plan.getSelectionRequirement(), executionMode);
        loader.load(bitmapSelection);
        pageCodec.openDependencyInto(
            container, bitmapSelection, SegmentKind.ALIGNED_BITMAP, dependencies, queryTelemetry);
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
        if (bitmapSelection != null) {
          result = result.withSelection(bitmapSelection);
        }
      } else {
        SegmentSelection selection =
            select(container.getDirectory(), plan.getSelectionRequirement(), executionMode);
        loader.load(selection);
        Column opened =
            pageCodec.openColumns(
                container, selection, adapter, dataType, dependencies, queryTelemetry);
        CroppedData valueData = cropData(opened, selection, plan.getValueRanges(), dataType);
        CroppedData candidate =
            intent.isAligned()
                ? rehydrateAligned(valueData, plan.getRowRanges(), bitmap, dataType)
                : valueData;
        result = finishData(plan, intent, candidate, selection, container.getDirectory());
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

  private SegmentSelection select(
      SegmentDirectory directory,
      QueryRequirement requirement,
      AuthenticatedQueryExecutionMode executionMode) {
    return executionMode == AuthenticatedQueryExecutionMode.SEGMENT_AEAD_ALL
        ? selector.selectAll(directory)
        : selector.select(directory, requirement);
  }

  /** Uses the ordinary encoded streams after opening a whole-page authentication unit once. */
  public QueryResult executeWholePage(
      AuthenticatedSegmentContainer container,
      VerifiedWholePage page,
      QueryIntent intent,
      TSDataType dataType,
      SegmentSelection openedSelection)
      throws IOException {
    try {
      AlignedBitmapIndex bitmap = intent.isAligned() ? page.getBitmap() : null;
      int logicalCount =
          bitmap == null ? container.getDirectory().getLogicalCount() : bitmap.getRowCount();
      QueryPlan plan = extractor.extractWholePage(container, intent, logicalCount);
      if (plan.requiresWholePageFallback()) {
        return QueryResult.fallback(plan, container.getDirectory().getCiphertextAreaLength());
      }
      if (plan.getPhase() == Phase.ALIGNED_BITMAP) {
        plan = extractor.resolveAligned(plan, bitmap, intent);
      }
      QueryResult result;
      if (plan.getPhase() == Phase.EMPTY) {
        result = emptyResult(plan, intent, dataType).withSelection(openedSelection);
      } else if (plan.getPhase() == Phase.METADATA_ONLY) {
        result = metadataResult(plan, intent, dataType, bitmap).withSelection(openedSelection);
      } else {
        Column column = page.readColumn(intent, dataType);
        boolean fullRange =
            plan.getValueRanges().size() == 1
                && plan.getValueRanges().get(0).getStartInclusive() == 0
                && plan.getValueRanges().get(0).getEndExclusive() == column.getPositionCount();
        if (!fullRange) {
          SegmentedColumnBuilder cropped =
              new SegmentedColumnBuilder(null, column.getPositionCount(), dataType);
          for (QueryRequirement.LogicalRange range : plan.getValueRanges()) {
            cropped.appendRange(
                column,
                Math.toIntExact(range.getStartInclusive()),
                Math.toIntExact(range.getEndExclusive() - range.getStartInclusive()));
          }
          column = cropped.build();
        }
        CroppedData data =
            new CroppedData(
                column,
                LogicalPositionRanges.fromRanges(plan.getValueRanges(), ScanOrder.ASCENDING));
        if (intent.isAligned()) {
          data = rehydrateAligned(data, plan.getRowRanges(), bitmap, dataType);
        }
        result = finishData(plan, intent, data, openedSelection, container.getDirectory());
      }
      telemetry.record(
          SecureTelemetry.Event.QUERY_COMMITTED, 1, result.getAuthenticatedCiphertextBytes());
      return result.withAvailableCiphertextBytes(
          container.getDirectory().getCiphertextAreaLength());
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
      TSDataType valueDataType,
      int timeUncompressedSize,
      int valueUncompressedSize)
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
      QueryResult time =
          executeStoredPage(
              timeContainer, timeIntent, timeAdapter, TSDataType.TIMESTAMP, timeUncompressedSize);
      if (!time.isCommitted()) {
        return PairedQueryResult.fallback(time.getPlan(), availableCiphertextBytes);
      }
      QueryIntent restrictedValue =
          valueIntent.restrictToLogicalRanges(time.getLogicalPositionRanges());
      QueryResult value =
          executeStoredPage(
              valueContainer, restrictedValue, valueAdapter, valueDataType, valueUncompressedSize);
      if (!value.isCommitted()) {
        return PairedQueryResult.fallback(value.getPlan(), availableCiphertextBytes);
      }
      Column matchedTime =
          value.getLogicalPositionCount() == 0
              ? null
              : selectMatchingTime(time, value.getLogicalPositionRanges());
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

  private static Column selectMatchingTime(QueryResult time, LogicalPositionRanges valuePositions) {
    if (!time.hasColumn()) {
      malformed();
    }
    return selectMatchingColumn(time.getColumn(), time.getLogicalPositionRanges(), valuePositions);
  }

  private static Column selectMatchingColumn(
      Column source,
      LogicalPositionRanges sourcePositions,
      LogicalPositionRanges selectedPositions) {
    if (source.getPositionCount() != sourcePositions.getPositionCount()) {
      malformed();
    }
    try {
      return sourcePositions.selectFrom(source, selectedPositions);
    } catch (IllegalArgumentException e) {
      malformed();
      return null;
    }
  }

  private static QueryResult emptyResult(QueryPlan plan, QueryIntent intent, TSDataType dataType) {
    Column column =
        intent.isProjected() && intent.getAggregation() == Aggregation.NONE
            ? NullColumn.create(dataType, 0)
            : null;
    return QueryResult.committed(plan, column, LogicalPositionRanges.empty(), 0, null, 0);
  }

  private static QueryResult metadataResult(
      QueryPlan plan, QueryIntent intent, TSDataType dataType, AlignedBitmapIndex bitmap) {
    if (intent.getAggregation() == Aggregation.COUNT) {
      long count =
          intent.isAligned()
              ? countAlignedNonNull(plan.getRowRanges(), bitmap)
              : plan.getCandidateRowCount();
      return QueryResult.committed(plan, null, LogicalPositionRanges.empty(), count, null, 0);
    }
    LogicalPositionRanges logicalPositions =
        LogicalPositionRanges.fromRanges(plan.getRowRanges(), intent.getScanOrder());
    Column column = null;
    if (intent.isProjected()) {
      if (!intent.isAligned() || !plan.getValueRanges().isEmpty()) {
        throw new IllegalStateException("Data-bearing metadata plan");
      }
      column = NullColumn.create(dataType, logicalPositions.getPositionCount());
    }
    return QueryResult.committed(
        plan, column, logicalPositions, logicalPositions.getPositionCount(), null, 0);
  }

  private static QueryResult finishData(
      QueryPlan plan,
      QueryIntent intent,
      CroppedData candidate,
      SegmentSelection selection,
      SegmentDirectory directory) {
    int positionCount = candidate.column.getPositionCount();
    BitMap selected = new BitMap(positionCount);
    selected.markAll();

    if (intent.isTimeColumn() && !intent.getTimeRanges().isEmpty()) {
      if (candidate.column.getDataType() != TSDataType.INT64
          && candidate.column.getDataType() != TSDataType.TIMESTAMP) {
        malformed();
      }
      if (!coversPageTimeRange(intent.getTimeRanges(), directory)) {
        selected =
            EncodedColumnFilterUtils.satisfy(
                candidate.column,
                selected,
                (column, position) ->
                    matchesTime(column.getLong(position), intent.getTimeRanges()));
      }
    }
    if (intent.getValuePredicateCapability() == ValuePredicateCapability.ENCODED_COLUMN) {
      selected =
          EncodedColumnFilterUtils.satisfy(candidate.column, selected, intent.getValuePredicate());
    } else if (intent.getValuePredicateCapability()
        == ValuePredicateCapability.MATERIALIZATION_REQUIRED) {
      for (int i = 0; i < positionCount; i++) {
        if (selected.isMarked(i)
            && (candidate.column.isNull(i)
                || !intent.getValuePredicate().test(candidate.column, i))) {
          selected.unmark(i);
        }
      }
    }

    long offset = plan.isPaginationPending() ? intent.getOffset() : 0;
    long limit = plan.isPaginationPending() ? intent.getLimit() : Long.MAX_VALUE;
    // The aligned non-null window has already chosen the correct end of the bitmap. Keep the
    // committed page in physical order; the query dataset owns final ascending/descending output.
    ScanOrder outputOrder =
        intent.isAlignedNonNullPagination() ? ScanOrder.ASCENDING : intent.getScanOrder();
    boolean columnRequired =
        intent.getAggregation() != Aggregation.COUNT
            && (intent.isProjected() || intent.getAggregation() != Aggregation.NONE);
    SelectedRows rows = selectRows(candidate, selected, outputOrder, offset, limit, columnRequired);
    long resultCount =
        intent.getAggregation() == Aggregation.COUNT ? rows.nonNullCount : rows.positionCount;
    return QueryResult.committed(
        plan, rows.column, rows.logicalPositions, resultCount, selection, selectedBytes(selection));
  }

  private static SelectedRows selectRows(
      CroppedData candidate,
      BitMap selected,
      ScanOrder outputOrder,
      long offset,
      long limit,
      boolean columnRequired) {
    int candidateCount = candidate.column.getPositionCount();
    if (columnRequired
        && outputOrder == ScanOrder.ASCENDING
        && candidate.logicalPositions.getOrder() == ScanOrder.ASCENDING
        && offset == 0
        && limit >= candidateCount
        && selected.isAllMarked()) {
      // COUNT does not require a column and therefore does not use this path. Other consumers can
      // retain the already cropped encoded column without recounting or rebuilding every row.
      return new SelectedRows(candidate.column, candidate.logicalPositions, candidateCount, 0);
    }
    int selectedCount = countSelected(selected, outputOrder, offset, limit);
    if (selectedCount == 0) {
      return new SelectedRows(
          columnRequired ? NullColumn.create(candidate.column.getDataType(), 0) : null,
          LogicalPositionRanges.empty(),
          0,
          0);
    }

    LogicalPositionRanges.Builder logicalPositions = LogicalPositionRanges.builder(outputOrder);
    SegmentedColumnBuilder columnBuilder =
        columnRequired && outputOrder == ScanOrder.ASCENDING
            ? new SegmentedColumnBuilder(null, selectedCount, candidate.column.getDataType())
            : null;
    int[] descendingIndexes =
        columnRequired && outputOrder == ScanOrder.DESCENDING ? new int[selectedCount] : null;
    int position = outputOrder == ScanOrder.ASCENDING ? 0 : selected.getSize() - 1;
    int step = outputOrder == ScanOrder.ASCENDING ? 1 : -1;
    long skipped = 0;
    int output = 0;
    int nonNullCount = 0;
    int rangeStart = -1;
    int rangeLength = 0;
    SegmentedColumn.Cursor segmentCursor =
        candidate.column instanceof SegmentedColumn
            ? ((SegmentedColumn) candidate.column).cursor()
            : null;
    while (position >= 0 && position < selected.getSize() && output < selectedCount) {
      if (!selected.isMarked(position)) {
        position += step;
        continue;
      }
      if (skipped < offset) {
        skipped++;
        position += step;
        continue;
      }
      logicalPositions.addPosition(candidate.logicalPositions.getPosition(position));
      if (!(segmentCursor == null
          ? candidate.column.isNull(position)
          : segmentCursor.isNull(position))) {
        nonNullCount++;
      }
      if (columnBuilder != null) {
        if (rangeStart < 0) {
          rangeStart = position;
          rangeLength = 1;
        } else if (position == rangeStart + rangeLength) {
          rangeLength++;
        } else {
          columnBuilder.appendRange(candidate.column, rangeStart, rangeLength);
          rangeStart = position;
          rangeLength = 1;
        }
      } else if (descendingIndexes != null) {
        descendingIndexes[output] = position;
      }
      output++;
      position += step;
    }
    if (output != selectedCount) {
      malformed();
    }
    Column resultColumn = null;
    if (columnBuilder != null) {
      if (rangeStart >= 0) {
        columnBuilder.appendRange(candidate.column, rangeStart, rangeLength);
      }
      resultColumn =
          selectedCount == candidate.column.getPositionCount()
                  && offset == 0
                  && limit >= selectedCount
              ? candidate.column
              : columnBuilder.build();
    } else if (descendingIndexes != null) {
      // Descending output is a final ordering boundary; Column has no reverse-region view.
      resultColumn = candidate.column.getPositions(descendingIndexes, 0, descendingIndexes.length);
    }
    return new SelectedRows(resultColumn, logicalPositions.build(), selectedCount, nonNullCount);
  }

  private static CroppedData cropData(
      Column opened,
      SegmentSelection selection,
      List<QueryRequirement.LogicalRange> exactRanges,
      TSDataType dataType) {
    // When scattered hits have already opened a contiguous span of data segments, gather the
    // requested ordinals directly. This avoids building an encoded region per short run and
    // changes neither which ciphertexts are opened nor the exact published rows.
    if (exactRanges.size() > 1 && count(exactRanges) <= 2L * exactRanges.size()) {
      long first = -1;
      long end = -1;
      for (SegmentDirectory.Entry entry : selection.getSelectedEntries()) {
        SegmentDescriptor descriptor = entry.getDescriptor();
        if (!isDataSegment(descriptor.getSegmentKind())) {
          continue;
        }
        if (first < 0) {
          first = descriptor.getLogicalStart();
        } else if (descriptor.getLogicalStart() != end) {
          first = -1;
          break;
        }
        end = Math.addExact(descriptor.getLogicalStart(), descriptor.getLogicalCount());
      }
      if (first >= 0
          && end - first == opened.getPositionCount()
          && exactRanges.get(0).getStartInclusive() >= first
          && exactRanges.get(exactRanges.size() - 1).getEndExclusive() <= end) {
        LogicalPositionRanges positions =
            LogicalPositionRanges.fromRanges(exactRanges, ScanOrder.ASCENDING);
        return new CroppedData(positions.gatherFromContiguous(opened, first), positions);
      }
    }
    int selectedCount = Math.toIntExact(countSelectedPositions(selection, exactRanges));
    SegmentedColumnBuilder cropped = new SegmentedColumnBuilder(null, selectedCount, dataType);
    LogicalPositionRanges.Builder logicalPositions =
        LogicalPositionRanges.builder(ScanOrder.ASCENDING);
    int openedOffset = 0;
    int output = 0;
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
        if (start < end) {
          int length = Math.toIntExact(end - start);
          cropped.appendRange(
              opened, Math.addExact(openedOffset, Math.toIntExact(start - segmentStart)), length);
          logicalPositions.addRange(start, end);
          output = Math.addExact(output, length);
        }
      }
      openedOffset = Math.addExact(openedOffset, descriptor.getLogicalCount());
    }
    if (openedOffset != opened.getPositionCount()) {
      malformed();
    }
    if (output != selectedCount) {
      malformed();
    }
    Column croppedColumn = selectedCount == opened.getPositionCount() ? opened : cropped.build();
    return new CroppedData(croppedColumn, logicalPositions.build());
  }

  private static long countSelectedPositions(
      SegmentSelection selection, List<QueryRequirement.LogicalRange> exactRanges) {
    long count = 0;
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
        if (start < end) {
          count = Math.addExact(count, end - start);
        }
      }
    }
    return count;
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
    LogicalPositionRanges rows = LogicalPositionRanges.fromRanges(rowRanges, ScanOrder.ASCENDING);
    if (bitmap.getNonNullCount() == bitmap.getRowCount()) {
      // Row ordinals and value ordinals coincide. A scattered predicate can have thousands
      // of small ranges; the already cropped encoded column is in exactly that order.
      if (rowCount != values.column.getPositionCount()
          || !rows.hasSamePositions(values.logicalPositions)
          || (!rows.isEmpty() && rows.getPosition(rowCount - 1) >= bitmap.getRowCount())) {
        malformed();
      }
      return new CroppedData(values.column, rows);
    }
    SegmentedColumnBuilder builder = new SegmentedColumnBuilder(null, rowCount, dataType);
    int valueInput = 0;
    int nonNullCount = bitmap.getNonNullCount();
    boolean allNull = nonNullCount == 0;
    for (QueryRequirement.LogicalRange range : rowRanges) {
      if (allNull) {
        int runLength = Math.toIntExact(range.getEndExclusive() - range.getStartInclusive());
        builder.appendNulls(runLength);
        continue;
      }
      for (long rowValue = range.getStartInclusive(); rowValue < range.getEndExclusive(); ) {
        int row = Math.toIntExact(rowValue);
        boolean isNull = bitmap.isNull(row);
        int runEnd = bitmap.runEnd(row, Math.toIntExact(range.getEndExclusive()));
        int runLength = runEnd - row;
        if (isNull) {
          builder.appendNulls(runLength);
        } else {
          int expectedOrdinal = bitmap.valueOrdinalBefore(row);
          validateAlignedValueRun(values.logicalPositions, valueInput, expectedOrdinal, runLength);
          builder.appendRange(values.column, valueInput, runLength);
          valueInput += runLength;
        }
        rowValue = runEnd;
      }
    }
    if (valueInput != values.column.getPositionCount() || rows.getPositionCount() != rowCount) {
      malformed();
    }
    return new CroppedData(builder.build(), rows);
  }

  static void validateAlignedValueRun(
      LogicalPositionRanges valuePositions, int valueInput, int expectedOrdinal, int runLength) {
    if (!valuePositions.matchesAscendingRange(valueInput, expectedOrdinal, runLength)) {
      malformed();
    }
  }

  private static int countSelected(BitMap selected, ScanOrder order, long offset, long limit) {
    long skipped = 0;
    int count = 0;
    int position = order == ScanOrder.ASCENDING ? 0 : selected.getSize() - 1;
    int step = order == ScanOrder.ASCENDING ? 1 : -1;
    while (position >= 0 && position < selected.getSize() && count < limit) {
      if (selected.isMarked(position)) {
        if (skipped < offset) {
          skipped++;
        } else {
          count++;
        }
      }
      position += step;
    }
    return count;
  }

  private static boolean coversPageTimeRange(
      List<QueryRequirement.TimeRange> ranges, SegmentDirectory directory) {
    if ((directory.getSelectionFlags() & SegmentDescriptor.TIME_RANGE_PRESENT) == 0) {
      return false;
    }
    for (QueryRequirement.TimeRange range : ranges) {
      if (range.getMinimumInclusive() <= directory.getTimeMin()
          && range.getMaximumInclusive() >= directory.getTimeMax()) {
        return true;
      }
    }
    return false;
  }

  private static boolean matchesTime(long timestamp, List<QueryRequirement.TimeRange> ranges) {
    for (QueryRequirement.TimeRange range : ranges) {
      if (timestamp >= range.getMinimumInclusive() && timestamp <= range.getMaximumInclusive()) {
        return true;
      }
    }
    return false;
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
    return kind.isData();
  }

  private static void malformed() {
    throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
  }

  private static final class CroppedData {
    private final Column column;
    private final LogicalPositionRanges logicalPositions;

    private CroppedData(Column column, LogicalPositionRanges logicalPositions) {
      if (column.getPositionCount() != logicalPositions.getPositionCount()) {
        malformed();
      }
      this.column = column;
      this.logicalPositions = logicalPositions;
    }
  }

  private static final class SelectedRows {
    private final Column column;
    private final LogicalPositionRanges logicalPositions;
    private final int positionCount;
    private final int nonNullCount;

    private SelectedRows(
        Column column,
        LogicalPositionRanges logicalPositions,
        int positionCount,
        int nonNullCount) {
      if (logicalPositions.getPositionCount() != positionCount
          || (column != null && column.getPositionCount() != positionCount)) {
        malformed();
      }
      this.column = column;
      this.logicalPositions = logicalPositions;
      this.positionCount = positionCount;
      this.nonNullCount = nonNullCount;
    }
  }

  public static final class QueryResult {
    private final QueryPlan plan;
    private final Column column;
    private final LogicalPositionRanges logicalPositions;
    private final long count;
    private final SegmentSelection selection;
    private final long authenticatedCiphertextBytes;
    private final long availableCiphertextBytes;
    private final boolean committed;

    private QueryResult(
        QueryPlan plan,
        Column column,
        LogicalPositionRanges logicalPositions,
        long count,
        SegmentSelection selection,
        long authenticatedCiphertextBytes,
        long availableCiphertextBytes,
        boolean committed) {
      if (plan == null
          || logicalPositions == null
          || (column != null && column.getPositionCount() != logicalPositions.getPositionCount())
          || count < 0
          || authenticatedCiphertextBytes < 0
          || availableCiphertextBytes < 0) {
        malformed();
      }
      this.plan = plan;
      this.column = column;
      this.logicalPositions = logicalPositions;
      this.count = count;
      this.selection = selection;
      this.authenticatedCiphertextBytes = authenticatedCiphertextBytes;
      this.availableCiphertextBytes = availableCiphertextBytes;
      this.committed = committed;
    }

    private static QueryResult committed(
        QueryPlan plan,
        Column column,
        LogicalPositionRanges positions,
        long count,
        SegmentSelection selection,
        long bytes) {
      return new QueryResult(plan, column, positions, count, selection, bytes, 0, true);
    }

    private static QueryResult fallback(QueryPlan plan, long availableCiphertextBytes) {
      return new QueryResult(
          plan, null, LogicalPositionRanges.empty(), 0, null, 0, availableCiphertextBytes, false);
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

    private QueryResult withSelection(SegmentSelection selected) {
      if (selected == null || selection != null || authenticatedCiphertextBytes != 0) {
        malformed();
      }
      return new QueryResult(
          plan,
          column,
          logicalPositions,
          count,
          selected,
          selectedBytes(selected),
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
      return logicalPositions.toArray();
    }

    public LogicalPositionRanges getLogicalPositionRanges() {
      return logicalPositions;
    }

    public int getLogicalPositionCount() {
      return logicalPositions.getPositionCount();
    }

    public boolean hasSameLogicalPositions(QueryResult other) {
      return other != null && logicalPositions.hasSamePositions(other.logicalPositions);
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
