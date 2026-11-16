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

package org.apache.tsfile.read;

import org.apache.tsfile.block.column.Column;
import org.apache.tsfile.encoding.segment.AuthenticatedPageQueryExecutor;
import org.apache.tsfile.encoding.segment.EncodingSegmentAdapter;
import org.apache.tsfile.encoding.segment.EncodingSegmentAdapters;
import org.apache.tsfile.encoding.segment.LogicalPositionRanges;
import org.apache.tsfile.encoding.segment.QueryIntent;
import org.apache.tsfile.encrypt.segment.AuthenticatedTsFileReaderSession;
import org.apache.tsfile.encrypt.segment.FileManifestV1;
import org.apache.tsfile.encrypt.segment.QueryRequirement;
import org.apache.tsfile.encrypt.segment.SecureFormatError;
import org.apache.tsfile.encrypt.segment.SecureFormatException;
import org.apache.tsfile.encrypt.segment.SegmentDescriptor;
import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.file.metadata.ChunkMetadata;
import org.apache.tsfile.file.metadata.enums.TSEncoding;
import org.apache.tsfile.read.common.TimeRange;
import org.apache.tsfile.read.common.block.column.NullColumn;
import org.apache.tsfile.read.common.block.column.SegmentedColumnBuilder;
import org.apache.tsfile.read.telemetry.QueryExecutionTelemetry;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Secure-query planning and page assembly kept outside the official sequence-reader control flow.
 */
final class AuthenticatedSelectiveQueryEngine {

  private final TsFileSequenceReader reader;

  AuthenticatedSelectiveQueryEngine(TsFileSequenceReader reader) {
    if (reader == null) {
      throw new IllegalArgumentException();
    }
    this.reader = reader;
  }

  CountResult countAligned(
      ChunkMetadata valueChunkMetadata, QueryIntent valueIntent, long maximumCount)
      throws IOException {
    if (valueChunkMetadata == null
        || valueIntent == null
        || !valueIntent.isAligned()
        || maximumCount < 0) {
      malformed();
    }
    if (maximumCount == 0) {
      return CountResult.committed(0, 0, 0, 0);
    }
    TsFileSequenceReader.StoredAuthenticatedChunk valueChunk =
        reader.readStoredAuthenticatedChunk(valueChunkMetadata, ignored -> true);
    EncodingSegmentAdapter adapter =
        EncodingSegmentAdapters.create(
            valueChunk.header.getEncodingType(), valueChunk.header.getDataType(), true, false);
    if (adapter == null) {
      throw new UnsupportedOperationException();
    }
    long count = 0;
    long authenticatedBytes = 0;
    long availableBytes = 0;
    long openedSegments = 0;
    for (TsFileSequenceReader.StoredAuthenticatedPage page : valueChunk.pages) {
      if (count >= maximumCount) {
        break;
      }
      if (page.manifestPage == null) {
        continue;
      }
      QueryIntent pageIntent =
          valueIntent
              .forColumnOrdinal(page.manifestPage.getPageIdentity().getColumnOrdinal())
              .withAggregation(QueryIntent.Aggregation.COUNT);
      AuthenticatedPageQueryExecutor.QueryResult result =
          reader.queryAuthenticatedPageSelective(
              page, pageIntent, adapter, valueChunk.header.getDataType());
      if (!result.isCommitted()) {
        return CountResult.fallback();
      }
      count = Math.addExact(count, Math.min(result.getCount(), maximumCount - count));
      authenticatedBytes =
          Math.addExact(authenticatedBytes, result.getAuthenticatedCiphertextBytes());
      availableBytes = Math.addExact(availableBytes, result.getAvailableCiphertextBytes());
      openedSegments = Math.addExact(openedSegments, selectedEntryCount(result));
    }
    return CountResult.committed(count, authenticatedBytes, availableBytes, openedSegments);
  }

  CountResult countNonAligned(
      ChunkMetadata chunkMetadata, QueryIntent valueIntent, long maximumCount) throws IOException {
    if (chunkMetadata == null
        || valueIntent == null
        || valueIntent.isAligned()
        || maximumCount < 0) {
      malformed();
    }
    if (maximumCount == 0) {
      return CountResult.committed(0, 0, 0, 0);
    }
    TsFileSequenceReader.StoredAuthenticatedChunk chunk =
        reader.readStoredAuthenticatedChunk(chunkMetadata, ignored -> true);
    EncodingSegmentAdapter adapter =
        EncodingSegmentAdapters.create(
            chunk.header.getEncodingType(), chunk.header.getDataType(), false, false);
    if (adapter == null) {
      throw new UnsupportedOperationException();
    }
    long count = 0;
    long authenticatedBytes = 0;
    long availableBytes = 0;
    long openedSegments = 0;
    for (TsFileSequenceReader.StoredAuthenticatedPage page : chunk.pages) {
      if (count >= maximumCount) {
        break;
      }
      if (page.manifestPage == null) {
        continue;
      }
      QueryIntent pageIntent =
          valueIntent
              .forColumnOrdinal(page.manifestPage.getPageIdentity().getColumnOrdinal())
              .withAggregation(QueryIntent.Aggregation.COUNT);
      AuthenticatedPageQueryExecutor.QueryResult result =
          reader.queryAuthenticatedPageSelective(
              page, pageIntent, adapter, chunk.header.getDataType());
      if (!result.isCommitted()) {
        return CountResult.fallback();
      }
      count = Math.addExact(count, Math.min(result.getCount(), maximumCount - count));
      authenticatedBytes =
          Math.addExact(authenticatedBytes, result.getAuthenticatedCiphertextBytes());
      availableBytes = Math.addExact(availableBytes, result.getAvailableCiphertextBytes());
      openedSegments = Math.addExact(openedSegments, selectedEntryCount(result));
    }
    return CountResult.committed(count, authenticatedBytes, availableBytes, openedSegments);
  }

  List<PageResult> queryAligned(
      ChunkMetadata timeChunkMetadata,
      List<ChunkMetadata> valueChunkMetadata,
      QueryIntent timeIntent,
      List<QueryIntent> requestedValueIntents,
      boolean ascending,
      AuthenticatedQueryWindow queryWindow,
      List<TimeRange> rowDeletionIntervals,
      List<List<TimeRange>> valueDeletionIntervals)
      throws IOException {
    return queryAligned(
        timeChunkMetadata,
        valueChunkMetadata,
        timeIntent,
        requestedValueIntents,
        ascending,
        queryWindow,
        rowDeletionIntervals,
        valueDeletionIntervals,
        QueryExecutionTelemetry.NONE);
  }

  List<PageResult> queryAligned(
      ChunkMetadata timeChunkMetadata,
      List<ChunkMetadata> valueChunkMetadata,
      QueryIntent timeIntent,
      List<QueryIntent> requestedValueIntents,
      boolean ascending,
      AuthenticatedQueryWindow queryWindow,
      List<TimeRange> rowDeletionIntervals,
      List<List<TimeRange>> valueDeletionIntervals,
      QueryExecutionTelemetry queryTelemetry)
      throws IOException {
    if (!reader.isAuthenticatedSegmentsEnabled()
        || timeChunkMetadata == null
        || valueChunkMetadata == null
        || valueChunkMetadata.isEmpty()
        || timeIntent == null
        || requestedValueIntents == null
        || requestedValueIntents.size() != valueChunkMetadata.size()
        || queryWindow == null
        || rowDeletionIntervals == null
        || valueDeletionIntervals == null
        || queryTelemetry == null
        || valueDeletionIntervals.size() != valueChunkMetadata.size()
        || !timeIntent.isTimeColumn()) {
      malformed();
    }
    for (QueryIntent valueIntent : requestedValueIntents) {
      if (valueIntent == null || !valueIntent.isAligned()) {
        malformed();
      }
    }
    if (queryWindow.isDone()) {
      return Collections.emptyList();
    }

    boolean hasValuePredicate = false;
    for (QueryIntent valueIntent : requestedValueIntents) {
      hasValuePredicate |=
          valueIntent.getValuePredicateCapability() != QueryIntent.ValuePredicateCapability.NONE;
    }
    List<QueryRequirement.TimeRange> requestedTimeRanges = timeIntent.getTimeRanges();
    TsFileSequenceReader.StoredAuthenticatedChunk timeChunk =
        reader.readStoredAuthenticatedChunk(
            timeChunkMetadata,
            page -> manifestPageMatchesTime(page, requestedTimeRanges),
            queryTelemetry);
    if (timeChunk.pages.isEmpty()) {
      return Collections.emptyList();
    }
    TsFileSequenceReader.StoredAuthenticatedPage firstTimePage = firstPage(timeChunk);
    if (firstTimePage == null) {
      malformed();
    }
    timeIntent =
        timeIntent.forColumnOrdinal(
            firstTimePage.manifestPage.getPageIdentity().getColumnOrdinal());
    EncodingSegmentAdapter timeAdapter =
        EncodingSegmentAdapters.create(
            timeChunk.header.getEncodingType(), TSDataType.INT64, false, true);
    if (timeAdapter == null) {
      throw new UnsupportedOperationException();
    }

    List<TsFileSequenceReader.StoredAuthenticatedChunk> valueChunks =
        new ArrayList<>(valueChunkMetadata.size());
    List<EncodingSegmentAdapter> valueAdapters = new ArrayList<>(valueChunkMetadata.size());
    List<QueryIntent> valueIntents = new ArrayList<>(valueChunkMetadata.size());
    Set<Integer> selectedPageOrdinals = new HashSet<>();
    for (TsFileSequenceReader.StoredAuthenticatedPage page : timeChunk.pages) {
      selectedPageOrdinals.add(page.manifestPage.getPageIdentity().getPageOrdinal());
    }
    for (int columnIndex = 0; columnIndex < valueChunkMetadata.size(); columnIndex++) {
      ChunkMetadata metadata = valueChunkMetadata.get(columnIndex);
      TsFileSequenceReader.StoredAuthenticatedChunk valueChunk =
          reader.readStoredAuthenticatedChunk(
              metadata,
              page -> selectedPageOrdinals.contains(page.getPageIdentity().getPageOrdinal()),
              queryTelemetry);
      TsFileSequenceReader.StoredAuthenticatedPage identityPage = firstPage(valueChunk);
      EncodingSegmentAdapter adapter = null;
      QueryIntent resolvedIntent = null;
      if (identityPage != null) {
        adapter =
            EncodingSegmentAdapters.create(
                valueChunk.header.getEncodingType(), valueChunk.header.getDataType(), true, false);
        if (adapter == null) {
          throw new UnsupportedOperationException();
        }
        resolvedIntent =
            requestedValueIntents
                .get(columnIndex)
                .forColumnOrdinal(identityPage.manifestPage.getPageIdentity().getColumnOrdinal());
      }
      valueChunks.add(valueChunk);
      valueAdapters.add(adapter);
      valueIntents.add(resolvedIntent);
    }

    List<PageResult> results = new ArrayList<>(timeChunk.pages.size());
    int pageIndex = ascending ? 0 : timeChunk.pages.size() - 1;
    while (pageIndex >= 0 && pageIndex < timeChunk.pages.size() && !queryWindow.isDone()) {
      TsFileSequenceReader.StoredAuthenticatedPage timePage = timeChunk.pages.get(pageIndex);
      int pageOrdinal = timePage.manifestPage.getPageIdentity().getPageOrdinal();
      if (hasValuePredicate
          && valueChunks.size() == 1
          && !valueChunks.get(0).pagesByOrdinal.containsKey(pageOrdinal)) {
        pageIndex += ascending ? 1 : -1;
        continue;
      }
      boolean bitmapPagination =
          valueChunks.size() == 1
              && !hasValuePredicate
              && valueIntents.get(0) != null
              && requestedTimeRanges.isEmpty()
              && rowDeletionIntervals.isEmpty()
              && valueDeletionIntervals.get(0).isEmpty()
              && (queryWindow.getRemainingOffset() > 0
                  || queryWindow.getRemainingLimit() != Long.MAX_VALUE);
      if (bitmapPagination) {
        TsFileSequenceReader.StoredAuthenticatedChunk valueChunk = valueChunks.get(0);
        TsFileSequenceReader.StoredAuthenticatedPage valuePage =
            valueChunk.pagesByOrdinal.get(pageOrdinal);
        if (valuePage == null) {
          pageIndex += ascending ? 1 : -1;
          continue;
        }
        QueryIntent paginatedValueIntent =
            valueIntents
                .get(0)
                .withAlignedNonNullPagination(
                    queryWindow.getRemainingOffset(),
                    queryWindow.getRemainingLimit(),
                    ascending ? QueryIntent.ScanOrder.ASCENDING : QueryIntent.ScanOrder.DESCENDING);
        AuthenticatedPageQueryExecutor.QueryResult selectedValue =
            reader.queryAuthenticatedPageSelective(
                valuePage,
                paginatedValueIntent,
                valueAdapters.get(0),
                valueChunk.header.getDataType(),
                queryTelemetry);
        if (!selectedValue.isCommitted()) {
          results.add(
              PageResult.fallback(
                  selectedValue.getAvailableCiphertextBytes(), storageLayout(selectedValue)));
          pageIndex += ascending ? 1 : -1;
          continue;
        }
        long offsetConsumed = selectedValue.getPlan().getPaginationOffsetConsumed();
        if (offsetConsumed > queryWindow.getRemainingOffset()) {
          throw new SecureFormatException(SecureFormatError.IDENTITY_MISMATCH);
        }
        LogicalPositionRanges selectedPositions = selectedValue.getLogicalPositionRanges();
        if (selectedPositions.isEmpty()) {
          queryWindow.skipBeforeRead(offsetConsumed);
          results.add(
              PageResult.emptyCommitted(
                  selectedValue.getAuthenticatedCiphertextBytes(),
                  selectedValue.getAvailableCiphertextBytes(),
                  selectedEntryCount(selectedValue)));
          pageIndex += ascending ? 1 : -1;
          continue;
        }
        AuthenticatedPageQueryExecutor.QueryResult selectedTime =
            reader.queryAuthenticatedPageSelective(
                timePage,
                timeIntent.restrictToLogicalRanges(selectedPositions),
                timeAdapter,
                TSDataType.TIMESTAMP,
                queryTelemetry);
        long availableCiphertextBytes =
            Math.addExact(
                selectedValue.getAvailableCiphertextBytes(),
                selectedTime.getAvailableCiphertextBytes());
        if (!selectedTime.isCommitted()
            || !selectedPositions.hasSamePositions(selectedTime.getLogicalPositionRanges())) {
          results.add(
              PageResult.fallback(
                  availableCiphertextBytes,
                  mergeStorageLayouts(storageLayout(selectedValue), storageLayout(selectedTime))));
          pageIndex += ascending ? 1 : -1;
          continue;
        }
        PageResult pageResult =
            PageResult.committed(
                selectedTime.getColumn(),
                Collections.singletonList(selectedValue.getColumn()),
                Math.addExact(
                    selectedValue.getAuthenticatedCiphertextBytes(),
                    selectedTime.getAuthenticatedCiphertextBytes()),
                availableCiphertextBytes,
                Math.addExact(selectedEntryCount(selectedValue), selectedEntryCount(selectedTime)));
        queryWindow.skipBeforeRead(offsetConsumed);
        queryWindow.publish(pageResult.getPositionCount());
        results.add(pageResult);
        pageIndex += ascending ? 1 : -1;
        continue;
      }
      AuthenticatedPageQueryExecutor.QueryResult selectedTime =
          reader.queryAuthenticatedPageSelective(
              timePage, timeIntent, timeAdapter, TSDataType.TIMESTAMP, queryTelemetry);
      long availableCiphertextBytes = selectedTime.getAvailableCiphertextBytes();
      if (!selectedTime.isCommitted()) {
        results.add(PageResult.fallback(availableCiphertextBytes, storageLayout(selectedTime)));
        pageIndex += ascending ? 1 : -1;
        continue;
      }

      LogicalPositionRanges selectedPositions = selectedTime.getLogicalPositionRanges();
      Column[] selectedValues = new Column[valueChunks.size()];
      LogicalPositionRanges[] selectedValuePositions =
          new LogicalPositionRanges[valueChunks.size()];
      boolean fallback = false;
      AuthenticatedQueryExecutionReport.StorageLayout fallbackLayout = storageLayout(selectedTime);
      long selectedCiphertextBytes = selectedTime.getAuthenticatedCiphertextBytes();
      long openedSegmentCount = selectedEntryCount(selectedTime);

      // Evaluate predicate columns first. Every subsequent predicate consumes the positions
      // selected by the previous one, so an AND across columns never needs a page-sized row mask.
      for (int columnIndex = 0; columnIndex < valueChunks.size(); columnIndex++) {
        if (requestedValueIntents.get(columnIndex).getValuePredicateCapability()
            == QueryIntent.ValuePredicateCapability.NONE) {
          continue;
        }
        TsFileSequenceReader.StoredAuthenticatedChunk valueChunk = valueChunks.get(columnIndex);
        TsFileSequenceReader.StoredAuthenticatedPage valuePage =
            valueChunk.pagesByOrdinal.get(pageOrdinal);
        if (valuePage == null) {
          selectedPositions = LogicalPositionRanges.empty();
          continue;
        }
        QueryIntent restrictedValue =
            valueIntents.get(columnIndex).restrictToLogicalRanges(selectedPositions);
        AuthenticatedPageQueryExecutor.QueryResult selectedValue =
            reader.queryAuthenticatedPageSelective(
                valuePage,
                restrictedValue,
                valueAdapters.get(columnIndex),
                valueChunk.header.getDataType(),
                queryTelemetry);
        availableCiphertextBytes =
            Math.addExact(availableCiphertextBytes, selectedValue.getAvailableCiphertextBytes());
        if (!selectedValue.isCommitted()) {
          fallback = true;
          fallbackLayout = mergeStorageLayouts(fallbackLayout, storageLayout(selectedValue));
          break;
        }
        LogicalPositionRanges valuePositions =
            excludeDeletedPositions(
                selectedTime,
                selectedValue.getLogicalPositionRanges(),
                valueDeletionIntervals.get(columnIndex));
        selectedCiphertextBytes =
            Math.addExact(selectedCiphertextBytes, selectedValue.getAuthenticatedCiphertextBytes());
        openedSegmentCount = Math.addExact(openedSegmentCount, selectedEntryCount(selectedValue));
        selectedValues[columnIndex] = selectedValue.getColumn();
        selectedValuePositions[columnIndex] = selectedValue.getLogicalPositionRanges();
        selectedPositions = valuePositions;
      }

      // Read projection-only columns only at the final predicate intersection. Predicate columns
      // reuse their already authenticated encoded result and are narrowed without scalar copying.
      for (int columnIndex = 0; !fallback && columnIndex < valueChunks.size(); columnIndex++) {
        if (selectedValues[columnIndex] != null) {
          selectedValues[columnIndex] =
              selectMatchingColumn(
                  selectedValues[columnIndex],
                  selectedValuePositions[columnIndex],
                  selectedPositions);
          continue;
        }
        TsFileSequenceReader.StoredAuthenticatedChunk valueChunk = valueChunks.get(columnIndex);
        TsFileSequenceReader.StoredAuthenticatedPage valuePage =
            valueChunk.pagesByOrdinal.get(pageOrdinal);
        if (valuePage == null || selectedPositions.isEmpty()) {
          selectedValues[columnIndex] =
              NullColumn.create(
                  valueChunk.header.getDataType(), selectedPositions.getPositionCount());
          continue;
        }
        QueryIntent restrictedValue =
            valueIntents.get(columnIndex).restrictToLogicalRanges(selectedPositions);
        AuthenticatedPageQueryExecutor.QueryResult selectedValue =
            reader.queryAuthenticatedPageSelective(
                valuePage,
                restrictedValue,
                valueAdapters.get(columnIndex),
                valueChunk.header.getDataType(),
                queryTelemetry);
        availableCiphertextBytes =
            Math.addExact(availableCiphertextBytes, selectedValue.getAvailableCiphertextBytes());
        if (!selectedValue.isCommitted()
            || !selectedPositions.hasSamePositions(selectedValue.getLogicalPositionRanges())) {
          fallback = true;
          fallbackLayout = mergeStorageLayouts(fallbackLayout, storageLayout(selectedValue));
          break;
        }
        selectedCiphertextBytes =
            Math.addExact(selectedCiphertextBytes, selectedValue.getAuthenticatedCiphertextBytes());
        openedSegmentCount = Math.addExact(openedSegmentCount, selectedEntryCount(selectedValue));
        selectedValues[columnIndex] = selectedValue.getColumn();
      }
      Column outputTime = selectMatchingTime(selectedTime, selectedPositions);
      PageResult pageResult =
          fallback
              ? PageResult.fallback(availableCiphertextBytes, fallbackLayout)
              : PageResult.committed(
                  outputTime,
                  Arrays.asList(selectedValues),
                  selectedCiphertextBytes,
                  availableCiphertextBytes,
                  openedSegmentCount);
      if (pageResult.isCommitted()) {
        pageResult =
            pageResult.applyWindow(
                queryWindow, ascending, rowDeletionIntervals, valueDeletionIntervals);
      }
      results.add(pageResult);
      pageIndex += ascending ? 1 : -1;
    }
    return Collections.unmodifiableList(results);
  }

  List<PageResult> queryNonAligned(
      ChunkMetadata chunkMetadata,
      QueryIntent timeIntent,
      QueryIntent valueIntent,
      boolean ascending,
      AuthenticatedQueryWindow queryWindow,
      List<TimeRange> deletionIntervals)
      throws IOException {
    return queryNonAligned(
        chunkMetadata,
        timeIntent,
        valueIntent,
        ascending,
        queryWindow,
        deletionIntervals,
        QueryExecutionTelemetry.NONE);
  }

  List<PageResult> queryNonAligned(
      ChunkMetadata chunkMetadata,
      QueryIntent timeIntent,
      QueryIntent valueIntent,
      boolean ascending,
      AuthenticatedQueryWindow queryWindow,
      List<TimeRange> deletionIntervals,
      QueryExecutionTelemetry queryTelemetry)
      throws IOException {
    if (!reader.isAuthenticatedSegmentsEnabled()
        || chunkMetadata == null
        || timeIntent == null
        || valueIntent == null
        || queryWindow == null
        || deletionIntervals == null
        || queryTelemetry == null
        || !timeIntent.isTimeColumn()
        || valueIntent.isAligned()) {
      malformed();
    }
    if (queryWindow.isDone()) {
      return Collections.emptyList();
    }

    List<QueryRequirement.TimeRange> requestedTimeRanges = timeIntent.getTimeRanges();
    TsFileSequenceReader.StoredAuthenticatedChunk chunk =
        reader.readStoredAuthenticatedChunk(
            chunkMetadata,
            page -> manifestPageMatchesTime(page, requestedTimeRanges),
            queryTelemetry);
    if (chunk.pages.isEmpty()) {
      return Collections.emptyList();
    }
    TsFileSequenceReader.StoredAuthenticatedPage firstPage = firstPage(chunk);
    if (firstPage == null) {
      malformed();
    }
    int columnOrdinal = firstPage.manifestPage.getPageIdentity().getColumnOrdinal();
    timeIntent = timeIntent.forColumnOrdinal(columnOrdinal);
    valueIntent = valueIntent.forColumnOrdinal(columnOrdinal);

    TSEncoding timeEncoding = reader.authenticatedTimeEncoding();
    EncodingSegmentAdapter timeAdapter =
        EncodingSegmentAdapters.create(timeEncoding, TSDataType.INT64, false, true);
    EncodingSegmentAdapter valueAdapter =
        EncodingSegmentAdapters.create(
            chunk.header.getEncodingType(), chunk.header.getDataType(), false, false);
    if (timeAdapter == null || valueAdapter == null) {
      throw new UnsupportedOperationException();
    }

    List<PageResult> results = new ArrayList<>(chunk.pages.size());
    int pageIndex = ascending ? 0 : chunk.pages.size() - 1;
    while (pageIndex >= 0 && pageIndex < chunk.pages.size() && !queryWindow.isDone()) {
      TsFileSequenceReader.StoredAuthenticatedPage page = chunk.pages.get(pageIndex);
      PageResult result =
          queryNonAlignedPage(
              page,
              timeIntent,
              valueIntent,
              timeAdapter,
              valueAdapter,
              chunk.header.getDataType(),
              ascending,
              queryWindow,
              deletionIntervals,
              queryTelemetry);
      results.add(result);
      pageIndex += ascending ? 1 : -1;
    }
    return Collections.unmodifiableList(results);
  }

  /** Executes exactly one manifest-selected page after the caller supplies its query window. */
  PageResult queryNonAlignedPage(
      TsFileSequenceReader.StoredAuthenticatedPage page,
      QueryIntent timeIntent,
      QueryIntent valueIntent,
      EncodingSegmentAdapter timeAdapter,
      EncodingSegmentAdapter valueAdapter,
      TSDataType valueDataType,
      boolean ascending,
      AuthenticatedQueryWindow queryWindow,
      List<TimeRange> deletionIntervals,
      QueryExecutionTelemetry queryTelemetry)
      throws IOException {
    if (page == null
        || page.manifestPage == null
        || timeIntent == null
        || valueIntent == null
        || timeAdapter == null
        || valueAdapter == null
        || valueDataType == null
        || queryWindow == null
        || deletionIntervals == null
        || queryTelemetry == null) {
      malformed();
    }
    boolean pageWindowApplied =
        timeIntent.getTimeRanges().isEmpty()
            && deletionIntervals.isEmpty()
            && valueIntent.getValuePredicateCapability()
                == QueryIntent.ValuePredicateCapability.NONE;
    QueryIntent pageTimeIntent = timeIntent;
    if (pageWindowApplied) {
      long pageRows = Integer.toUnsignedLong(page.manifestPage.getLogicalCount());
      long skipped = Math.min(queryWindow.getRemainingOffset(), pageRows);
      queryWindow.skipBeforeRead(skipped);
      if (skipped == pageRows || queryWindow.isDone()) {
        return PageResult.emptyCommitted(0, page.manifestPage.getBodyLength(), 0);
      }
      long selected = Math.min(queryWindow.getRemainingLimit(), pageRows - skipped);
      long logicalStart = page.manifestPage.getLogicalStart();
      long rangeStart;
      long rangeEnd;
      if (ascending) {
        rangeStart = Math.addExact(logicalStart, skipped);
        rangeEnd = Math.addExact(rangeStart, selected);
      } else {
        rangeEnd = Math.addExact(logicalStart, pageRows - skipped);
        rangeStart = rangeEnd - selected;
      }
      pageTimeIntent = timeIntent.withLogicalRange(rangeStart, rangeEnd);
    }
    try (AuthenticatedTsFileReaderSession.SelectivePage selectivePage =
        reader.openAuthenticatedPageSelective(page, queryTelemetry)) {
      AuthenticatedPageQueryExecutor.QueryResult selectedTime =
          selectivePage.query(pageTimeIntent, timeAdapter, TSDataType.TIMESTAMP);
      if (!selectedTime.isCommitted()) {
        return PageResult.fallback(
            selectedTime.getAvailableCiphertextBytes(), storageLayout(selectedTime));
      }

      QueryIntent restrictedValue =
          valueIntent.restrictToLogicalRanges(selectedTime.getLogicalPositionRanges());
      AuthenticatedPageQueryExecutor.QueryResult selectedValue =
          selectivePage.query(restrictedValue, valueAdapter, valueDataType);
      PageResult result;
      if (!selectedValue.isCommitted()) {
        result =
            PageResult.fallback(
                selectedTime.getAvailableCiphertextBytes(),
                mergeStorageLayouts(storageLayout(selectedTime), storageLayout(selectedValue)));
      } else {
        boolean filteredValue =
            valueIntent.getValuePredicateCapability() != QueryIntent.ValuePredicateCapability.NONE;
        LogicalPositionRanges valuePositions = selectedValue.getLogicalPositionRanges();
        if (!filteredValue
            && !selectedTime.getLogicalPositionRanges().hasSamePositions(valuePositions)) {
          return PageResult.fallback(
              selectedTime.getAvailableCiphertextBytes(),
              AuthenticatedQueryExecutionReport.StorageLayout.SEGMENTED_SELECTIVE);
        }
        Column outputTime =
            filteredValue
                ? selectMatchingTime(selectedTime, valuePositions)
                : selectedTime.getColumn();
        result =
            PageResult.committed(
                outputTime,
                Collections.singletonList(selectedValue.getColumn()),
                Math.addExact(
                    selectedTime.getAuthenticatedCiphertextBytes(),
                    selectedValue.getAuthenticatedCiphertextBytes()),
                selectedTime.getAvailableCiphertextBytes(),
                Math.addExact(selectedEntryCount(selectedTime), selectedEntryCount(selectedValue)));
      }
      if (result.isCommitted()) {
        if (pageWindowApplied) {
          queryWindow.publish(result.getPositionCount());
        } else {
          result =
              result.applyWindow(
                  queryWindow, ascending, deletionIntervals, Collections.emptyList());
        }
      }
      return result;
    }
  }

  private static Column selectMatchingTime(
      AuthenticatedPageQueryExecutor.QueryResult time, LogicalPositionRanges selectedPositions) {
    if (time == null || selectedPositions == null || !time.hasColumn()) {
      malformed();
    }
    return selectMatchingColumn(
        time.getColumn(), time.getLogicalPositionRanges(), selectedPositions);
  }

  private static Column selectMatchingColumn(
      Column column,
      LogicalPositionRanges sourcePositions,
      LogicalPositionRanges selectedPositions) {
    if (column == null || sourcePositions == null || selectedPositions == null) {
      malformed();
    }
    try {
      return sourcePositions.selectFrom(column, selectedPositions);
    } catch (IllegalArgumentException e) {
      throw new SecureFormatException(SecureFormatError.IDENTITY_MISMATCH);
    }
  }

  private static LogicalPositionRanges excludeDeletedPositions(
      AuthenticatedPageQueryExecutor.QueryResult time,
      LogicalPositionRanges selectedPositions,
      List<TimeRange> deletionIntervals) {
    if (deletionIntervals.isEmpty() || selectedPositions.isEmpty()) {
      return selectedPositions;
    }
    Column selectedTime = selectMatchingTime(time, selectedPositions);
    LogicalPositionRanges.Builder retained =
        LogicalPositionRanges.builder(selectedPositions.getOrder());
    LogicalPositionRanges.Cursor cursor = selectedPositions.cursor();
    for (int index = 0; index < selectedPositions.getPositionCount(); index++) {
      long logicalPosition = cursor.next();
      if (!isDeleted(selectedTime.getLong(index), deletionIntervals)) {
        retained.addPosition(logicalPosition);
      }
    }
    return retained.build();
  }

  private static boolean isDeleted(long timestamp, List<TimeRange> deletionIntervals) {
    for (TimeRange interval : deletionIntervals) {
      if (timestamp < interval.getMin()) {
        return false;
      }
      if (interval.contains(timestamp)) {
        return true;
      }
    }
    return false;
  }

  private static TsFileSequenceReader.StoredAuthenticatedPage firstPage(
      TsFileSequenceReader.StoredAuthenticatedChunk chunk) {
    TsFileSequenceReader.StoredAuthenticatedPage result = null;
    for (TsFileSequenceReader.StoredAuthenticatedPage page : chunk.pages) {
      if (page.container != null && page.manifestPage == null) {
        malformed();
      }
      if (page.manifestPage != null && result == null) {
        result = page;
      }
    }
    return result;
  }

  private static long selectedEntryCount(AuthenticatedPageQueryExecutor.QueryResult result) {
    return result.getSelection() == null ? 0 : result.getSelection().getSelectedEntries().size();
  }

  private static AuthenticatedQueryExecutionReport.StorageLayout storageLayout(
      AuthenticatedPageQueryExecutor.QueryResult result) {
    if (result == null || result.getPlan() == null) {
      return AuthenticatedQueryExecutionReport.StorageLayout.UNKNOWN;
    }
    return result.getPlan().getFallbackReason()
            == org.apache.tsfile.encoding.segment.QueryPlan.FallbackReason
                .CROSS_SEGMENT_OUTER_COMPRESSION
        ? AuthenticatedQueryExecutionReport.StorageLayout.PAGE_PRESERVING
        : AuthenticatedQueryExecutionReport.StorageLayout.SEGMENTED_SELECTIVE;
  }

  private static AuthenticatedQueryExecutionReport.StorageLayout mergeStorageLayouts(
      AuthenticatedQueryExecutionReport.StorageLayout left,
      AuthenticatedQueryExecutionReport.StorageLayout right) {
    return left == right ? left : AuthenticatedQueryExecutionReport.StorageLayout.UNKNOWN;
  }

  static boolean manifestPageMatchesTime(
      FileManifestV1.PageRecord page, List<QueryRequirement.TimeRange> timeRanges) {
    if (timeRanges.isEmpty()
        || (page.getSelectionFlags() & SegmentDescriptor.TIME_RANGE_PRESENT) == 0) {
      return true;
    }
    for (QueryRequirement.TimeRange range : timeRanges) {
      if (page.getTimeMin() <= range.getMaximumInclusive()
          && range.getMinimumInclusive() <= page.getTimeMax()) {
        return true;
      }
    }
    return false;
  }

  private static void malformed() {
    throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
  }

  static final class PageResult {
    private final Column timeColumn;
    private final List<Column> valueColumns;
    private final long authenticatedCiphertextBytes;
    private final long availableCiphertextBytes;
    private final long openedSegmentCount;
    private final AuthenticatedQueryExecutionReport.StorageLayout fallbackStorageLayout;
    private final boolean committed;

    private PageResult(
        Column timeColumn,
        List<Column> valueColumns,
        long authenticatedCiphertextBytes,
        long availableCiphertextBytes,
        long openedSegmentCount,
        AuthenticatedQueryExecutionReport.StorageLayout fallbackStorageLayout,
        boolean committed) {
      this.timeColumn = timeColumn;
      this.valueColumns =
          valueColumns == null ? null : Collections.unmodifiableList(new ArrayList<>(valueColumns));
      this.authenticatedCiphertextBytes = authenticatedCiphertextBytes;
      this.availableCiphertextBytes = availableCiphertextBytes;
      this.openedSegmentCount = openedSegmentCount;
      this.fallbackStorageLayout = fallbackStorageLayout;
      this.committed = committed;
    }

    private static PageResult committed(
        Column timeColumn,
        List<Column> valueColumns,
        long authenticatedCiphertextBytes,
        long availableCiphertextBytes,
        long openedSegmentCount) {
      if (timeColumn == null || valueColumns == null || valueColumns.isEmpty()) {
        malformed();
      }
      for (Column value : valueColumns) {
        if (value == null || value.getPositionCount() != timeColumn.getPositionCount()) {
          throw new SecureFormatException(SecureFormatError.IDENTITY_MISMATCH);
        }
      }
      return new PageResult(
          timeColumn,
          valueColumns,
          authenticatedCiphertextBytes,
          availableCiphertextBytes,
          openedSegmentCount,
          null,
          true);
    }

    private static PageResult fallback(
        long availableCiphertextBytes,
        AuthenticatedQueryExecutionReport.StorageLayout storageLayout) {
      return new PageResult(null, null, 0, availableCiphertextBytes, 0, storageLayout, false);
    }

    private static PageResult emptyCommitted(
        long authenticatedCiphertextBytes, long availableCiphertextBytes, long openedSegmentCount) {
      return new PageResult(
          null,
          null,
          authenticatedCiphertextBytes,
          availableCiphertextBytes,
          openedSegmentCount,
          null,
          true);
    }

    boolean isCommitted() {
      return committed;
    }

    Column getTimeColumn() {
      if (timeColumn == null) {
        throw new IllegalStateException();
      }
      return timeColumn;
    }

    List<Column> getValueColumns() {
      if (valueColumns == null) {
        throw new IllegalStateException();
      }
      return valueColumns;
    }

    long getAuthenticatedCiphertextBytes() {
      return authenticatedCiphertextBytes;
    }

    long getAvailableCiphertextBytes() {
      return availableCiphertextBytes;
    }

    long getOpenedSegmentCount() {
      return openedSegmentCount;
    }

    AuthenticatedQueryExecutionReport.StorageLayout getFallbackStorageLayout() {
      if (committed || fallbackStorageLayout == null) {
        throw new IllegalStateException();
      }
      return fallbackStorageLayout;
    }

    int getPositionCount() {
      return timeColumn == null ? 0 : timeColumn.getPositionCount();
    }

    private PageResult applyWindow(
        AuthenticatedQueryWindow queryWindow,
        boolean ascending,
        List<TimeRange> rowDeletionIntervals,
        List<List<TimeRange>> valueDeletionIntervals) {
      if (timeColumn == null
          || rowDeletionIntervals == null
          || valueDeletionIntervals == null
          || (!valueDeletionIntervals.isEmpty()
              && valueDeletionIntervals.size() != valueColumns.size())) {
        throw new IllegalArgumentException();
      }
      List<Column> visibleValues = applyValueDeletions(valueDeletionIntervals);
      if (rowDeletionIntervals.isEmpty()
          && queryWindow.getRemainingOffset() == 0
          && queryWindow.getRemainingLimit() >= getPositionCount()
          && visibleValues.stream().anyMatch(value -> !value.mayHaveNull())) {
        // One non-null column makes every row publishable, including rows with nulls in the
        // other columns. Keep the same window accounting without decoding timestamps or values.
        queryWindow.publish(getPositionCount());
        return visibleValues == valueColumns
            ? this
            : committed(
                timeColumn,
                visibleValues,
                authenticatedCiphertextBytes,
                availableCiphertextBytes,
                openedSegmentCount);
      }
      AuthenticatedQueryWindow.WindowSelection selection =
          queryWindow.selectPositions(
              timeColumn.getPositionCount(),
              ascending,
              position -> isPublishable(position, rowDeletionIntervals, visibleValues));
      if (selection.isIdentity()) {
        return visibleValues == valueColumns
            ? this
            : committed(
                timeColumn,
                visibleValues,
                authenticatedCiphertextBytes,
                availableCiphertextBytes,
                openedSegmentCount);
      }
      int[] positions = selection.getPositions();
      List<Column> selectedValues = new ArrayList<>(visibleValues.size());
      for (Column value : visibleValues) {
        selectedValues.add(value.getPositions(positions, 0, positions.length));
      }
      return committed(
          timeColumn.getPositions(positions, 0, positions.length),
          selectedValues,
          authenticatedCiphertextBytes,
          availableCiphertextBytes,
          openedSegmentCount);
    }

    private List<Column> applyValueDeletions(List<List<TimeRange>> intervalsByColumn) {
      if (intervalsByColumn.isEmpty()) {
        return valueColumns;
      }
      List<Column> visible = new ArrayList<>(valueColumns.size());
      boolean changed = false;
      for (int index = 0; index < valueColumns.size(); index++) {
        List<TimeRange> intervals = intervalsByColumn.get(index);
        Column value = valueColumns.get(index);
        Column masked = intervals.isEmpty() ? value : maskDeleted(value, intervals);
        visible.add(masked);
        changed |= masked != value;
      }
      return changed ? Collections.unmodifiableList(visible) : valueColumns;
    }

    private Column maskDeleted(Column value, List<TimeRange> intervals) {
      SegmentedColumnBuilder builder =
          new SegmentedColumnBuilder(null, value.getPositionCount(), value.getDataType());
      int start = 0;
      while (start < value.getPositionCount()) {
        boolean deleted = isDeleted(timeColumn.getLong(start), intervals);
        int end = start + 1;
        while (end < value.getPositionCount()
            && isDeleted(timeColumn.getLong(end), intervals) == deleted) {
          end++;
        }
        if (deleted) {
          builder.appendNulls(end - start);
        } else {
          builder.appendRange(value, start, end - start);
        }
        start = end;
      }
      return builder.build();
    }

    private boolean isPublishable(
        int position, List<TimeRange> rowDeletionIntervals, List<Column> visibleValues) {
      if (!rowDeletionIntervals.isEmpty()
          && isDeleted(timeColumn.getLong(position), rowDeletionIntervals)) {
        return false;
      }
      for (Column value : visibleValues) {
        if (!value.isNull(position)) {
          return true;
        }
      }
      return false;
    }

    private static boolean isDeleted(long timestamp, List<TimeRange> deletionIntervals) {
      for (TimeRange interval : deletionIntervals) {
        if (timestamp < interval.getMin()) {
          return false;
        }
        if (interval.contains(timestamp)) {
          return true;
        }
      }
      return false;
    }
  }

  static final class CountResult {
    private final boolean committed;
    private final long count;
    private final long authenticatedCiphertextBytes;
    private final long availableCiphertextBytes;
    private final long openedSegmentCount;

    private CountResult(
        boolean committed,
        long count,
        long authenticatedCiphertextBytes,
        long availableCiphertextBytes,
        long openedSegmentCount) {
      this.committed = committed;
      this.count = count;
      this.authenticatedCiphertextBytes = authenticatedCiphertextBytes;
      this.availableCiphertextBytes = availableCiphertextBytes;
      this.openedSegmentCount = openedSegmentCount;
    }

    private static CountResult committed(
        long count,
        long authenticatedCiphertextBytes,
        long availableCiphertextBytes,
        long openedSegmentCount) {
      return new CountResult(
          true, count, authenticatedCiphertextBytes, availableCiphertextBytes, openedSegmentCount);
    }

    private static CountResult fallback() {
      return new CountResult(false, 0, 0, 0, 0);
    }

    boolean isCommitted() {
      return committed;
    }

    long getCount() {
      return count;
    }

    long getAuthenticatedCiphertextBytes() {
      return authenticatedCiphertextBytes;
    }

    long getAvailableCiphertextBytes() {
      return availableCiphertextBytes;
    }

    long getOpenedSegmentCount() {
      return openedSegmentCount;
    }
  }
}
