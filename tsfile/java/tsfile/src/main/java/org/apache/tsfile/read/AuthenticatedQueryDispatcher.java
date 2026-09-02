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
import org.apache.tsfile.encoding.segment.QueryIntent;
import org.apache.tsfile.encrypt.segment.AuthenticatedQueryExecutionMode;
import org.apache.tsfile.encrypt.segment.SegmentDescriptor;
import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.file.metadata.ChunkMetadata;
import org.apache.tsfile.file.metadata.IDeviceID;
import org.apache.tsfile.read.common.Path;
import org.apache.tsfile.read.common.TimeRange;
import org.apache.tsfile.read.expression.QueryExpression;
import org.apache.tsfile.read.filter.basic.BinaryFilter;
import org.apache.tsfile.read.filter.basic.BinaryLogicalFilter;
import org.apache.tsfile.read.filter.basic.BooleanFilter;
import org.apache.tsfile.read.filter.basic.DoubleFilter;
import org.apache.tsfile.read.filter.basic.Filter;
import org.apache.tsfile.read.filter.basic.FloatFilter;
import org.apache.tsfile.read.filter.basic.IntegerFilter;
import org.apache.tsfile.read.filter.basic.LongFilter;
import org.apache.tsfile.read.filter.basic.StringFilter;
import org.apache.tsfile.read.filter.operator.Not;
import org.apache.tsfile.read.query.dataset.AuthenticatedMergedQueryDataSet;
import org.apache.tsfile.read.query.dataset.AuthenticatedQueryDataSet;
import org.apache.tsfile.read.query.dataset.QueryDataSet;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;

import static org.apache.tsfile.read.AuthenticatedQueryExecutionReport.FallbackReason.CHUNK_LAYOUT_MISMATCH;
import static org.apache.tsfile.read.AuthenticatedQueryExecutionReport.FallbackReason.FORCED_ALL_MATERIALIZATION;
import static org.apache.tsfile.read.AuthenticatedQueryExecutionReport.FallbackReason.NON_ALIGNED_LAYOUT;
import static org.apache.tsfile.read.AuthenticatedQueryExecutionReport.FallbackReason.OPERATOR_REQUIRES_MATERIALIZATION;
import static org.apache.tsfile.read.AuthenticatedQueryExecutionReport.FallbackReason.SELECTIVE_EXECUTION_DECLINED;
import static org.apache.tsfile.read.AuthenticatedQueryExecutionReport.FallbackReason.UNSUPPORTED_ENCODING;

/**
 * Plans authenticated selective scans without embedding secure-format policy in the public reader.
 */
final class AuthenticatedQueryDispatcher {

  private final TsFileSequenceReader fileReader;

  AuthenticatedQueryDispatcher(TsFileSequenceReader fileReader) {
    if (fileReader == null) {
      throw new IllegalArgumentException();
    }
    this.fileReader = fileReader;
  }

  CountOutcome tryCount(QueryExpression queryExpression, TsFileQueryOptions options)
      throws IOException {
    if (!fileReader.isAuthenticatedSegmentsEnabled()
        || queryExpression == null
        || options == null
        || queryExpression.hasQueryFilter()
        || queryExpression.getSelectedSeries() == null
        || queryExpression.getSelectedSeries().size() != 1
        || !options.getDeletionIntervals().isEmpty()) {
      return CountOutcome.notApplicable();
    }
    if (fileReader.getAuthenticatedQueryExecutionMode()
        == AuthenticatedQueryExecutionMode.FORCE_ALL_MATERIALIZE) {
      return CountOutcome.fallback();
    }

    Path path = queryExpression.getSelectedSeries().get(0);
    Map<String, List<ChunkMetadata>> chunks =
        fileReader.readChunkMetadataInDevice(path.getIDeviceID());
    List<ChunkMetadata> valueChunks = chunks.get(path.getMeasurement());
    if (valueChunks == null || valueChunks.isEmpty()) {
      return CountOutcome.notApplicable();
    }
    boolean aligned = chunks.containsKey("") && !chunks.get("").isEmpty();
    QueryIntent valueIntent =
        aligned
            ? QueryIntent.builder(0).aligned().aggregation(QueryIntent.Aggregation.COUNT).build()
            : QueryIntent.builder(0)
                .segmentFeatureFlags(
                    SegmentDescriptor.STREAM_ROLE_MASK, SegmentDescriptor.STREAM_ROLE_VALUE)
                .aggregation(QueryIntent.Aggregation.COUNT)
                .build();
    long count = 0;
    long selectedBytes = 0;
    long availableBytes = 0;
    long openedSegments = 0;
    long maximumCount = saturatedAdd(options.getOffset(), options.getLimit());
    try {
      for (ChunkMetadata chunk : valueChunks) {
        if (count >= maximumCount) {
          break;
        }
        long remainingCount = maximumCount - count;
        AuthenticatedSelectiveQueryEngine.CountResult result =
            aligned
                ? fileReader.countAuthenticatedAlignedColumn(chunk, valueIntent, remainingCount)
                : fileReader.countAuthenticatedNonAlignedColumn(chunk, valueIntent, remainingCount);
        if (!result.isCommitted()) {
          return CountOutcome.fallback();
        }
        count = Math.addExact(count, result.getCount());
        selectedBytes = Math.addExact(selectedBytes, result.getAuthenticatedCiphertextBytes());
        availableBytes = Math.addExact(availableBytes, result.getAvailableCiphertextBytes());
        openedSegments = Math.addExact(openedSegments, result.getOpenedSegmentCount());
      }
    } catch (UnsupportedOperationException e) {
      return CountOutcome.fallback();
    }

    long afterOffset = Math.max(0, count - Math.min(count, options.getOffset()));
    long windowedCount = Math.min(afterOffset, options.getLimit());
    AuthenticatedQueryExecutionReport report =
        AuthenticatedQueryExecutionReport.selective(
            false,
            selectedBytes,
            availableBytes,
            openedSegments,
            fileReader.getAuthenticatedSelectivePhysicalBytesRead());
    return CountOutcome.executed(valueChunks.get(0).getDataType(), windowedCount, report);
  }

  Outcome tryExecute(QueryExpression queryExpression, TsFileQueryOptions options)
      throws IOException {
    if (!fileReader.isAuthenticatedSegmentsEnabled()
        || queryExpression == null
        || options == null
        || queryExpression.getSelectedSeries() == null
        || queryExpression.getSelectedSeries().isEmpty()) {
      return Outcome.notApplicable();
    }
    AuthenticatedQueryExecutionMode executionMode = fileReader.getAuthenticatedQueryExecutionMode();
    if (executionMode == AuthenticatedQueryExecutionMode.FORCE_ALL_MATERIALIZE) {
      return fallback(FORCED_ALL_MATERIALIZATION);
    }

    List<Path> paths = queryExpression.getSelectedSeries();
    AuthenticatedExpressionAnalyzer.Analysis expression =
        AuthenticatedExpressionAnalyzer.analyze(queryExpression.getExpression());
    if (!expression.isSupported()) {
      return fallback(OPERATOR_REQUIRES_MATERIALIZATION);
    }
    Filter timeFilter = expression.getTimeFilter();
    List<AuthenticatedExpressionAnalyzer.ValuePredicate> valuePredicates =
        expression.getValuePredicates();
    List<Path> readPaths = new ArrayList<>(paths);
    for (AuthenticatedExpressionAnalyzer.ValuePredicate predicate : valuePredicates) {
      if (!readPaths.contains(predicate.getPath())) {
        readPaths.add(predicate.getPath());
      }
    }
    IDeviceID device = paths.get(0).getIDeviceID();
    boolean sameDevice = true;
    for (Path path : readPaths) {
      if (!device.equals(path.getIDeviceID())) {
        sameDevice = false;
        break;
      }
    }
    if (!sameDevice) {
      if (!valuePredicates.isEmpty()) {
        return fallback(OPERATOR_REQUIRES_MATERIALIZATION);
      }
      return tryExecuteIndependentSeries(paths, timeFilter, options, executionMode);
    }

    Map<String, List<ChunkMetadata>> chunks = fileReader.readChunkMetadataInDevice(device);
    List<ChunkMetadata> timeChunks = chunks.get("");
    boolean aligned = timeChunks != null && !timeChunks.isEmpty();
    List<List<ChunkMetadata>> valueChunksByPath = new ArrayList<>(readPaths.size());
    List<TSDataType> readDataTypes = new ArrayList<>(readPaths.size());
    if (aligned) {
      for (Path path : readPaths) {
        List<ChunkMetadata> valueChunks = chunks.get(path.getMeasurement());
        if (valueChunks == null || valueChunks.size() != timeChunks.size()) {
          return fallback(CHUNK_LAYOUT_MISMATCH);
        }
        valueChunksByPath.add(valueChunks);
        readDataTypes.add(valueChunks.get(0).getDataType());
      }
    } else {
      if (readPaths.size() != 1) {
        if (!valuePredicates.isEmpty()) {
          return fallback(NON_ALIGNED_LAYOUT);
        }
        return tryExecuteIndependentSeries(paths, timeFilter, options, executionMode);
      }
      List<ChunkMetadata> valueChunks = chunks.get(readPaths.get(0).getMeasurement());
      if (valueChunks == null || valueChunks.isEmpty()) {
        return fallback(CHUNK_LAYOUT_MISMATCH);
      }
      valueChunksByPath.add(valueChunks);
      readDataTypes.add(valueChunks.get(0).getDataType());
      timeChunks = valueChunks;
    }

    for (AuthenticatedExpressionAnalyzer.ValuePredicate predicate : valuePredicates) {
      int columnIndex = readPaths.indexOf(predicate.getPath());
      if (columnIndex < 0
          || !supportsValueFilter(predicate.getFilter(), readDataTypes.get(columnIndex))) {
        return fallback(OPERATOR_REQUIRES_MATERIALIZATION);
      }
    }
    QueryIntents intents =
        queryIntents(timeFilter, valuePredicates, readPaths, readDataTypes, aligned);
    AuthenticatedQueryWindow queryWindow =
        new AuthenticatedQueryWindow(options.getOffset(), options.getLimit());
    boolean ascending = options.getScanOrder() == TsFileQueryOptions.ScanOrder.ASCENDING;
    List<AuthenticatedQueryDataSet.CommittedBatch> committedBatches = new ArrayList<>();
    long selectedCiphertextBytes = 0;
    long availableCiphertextBytes = 0;
    long openedSegmentCount = 0;
    try {
      int chunkIndex = ascending ? 0 : timeChunks.size() - 1;
      while (chunkIndex >= 0 && chunkIndex < timeChunks.size() && !queryWindow.isDone()) {
        ChunkMetadata selectedTimeChunk = timeChunks.get(chunkIndex);
        if (!chunkMatchesTime(selectedTimeChunk, intents.timeRanges)) {
          chunkIndex += ascending ? 1 : -1;
          continue;
        }
        List<ChunkMetadata> selectedValueChunks = chunksAt(valueChunksByPath, chunkIndex);
        AuthenticatedDeletionPlan deletionPlan =
            aligned
                ? AuthenticatedDeletionPlan.aligned(
                    selectedTimeChunk, selectedValueChunks, options.getDeletionIntervals())
                : AuthenticatedDeletionPlan.nonAligned(
                    selectedTimeChunk, options.getDeletionIntervals());
        List<AuthenticatedSelectiveQueryEngine.PageResult> pageResults =
            aligned
                ? fileReader.queryAuthenticatedAlignedColumns(
                    selectedTimeChunk,
                    selectedValueChunks,
                    intents.timeIntent,
                    intents.valueIntents,
                    ascending,
                    queryWindow,
                    deletionPlan.getRowIntervals(),
                    deletionPlan.getValueIntervals())
                : fileReader.queryAuthenticatedNonAlignedColumn(
                    selectedTimeChunk,
                    intents.timeIntent,
                    intents.valueIntents.get(0),
                    ascending,
                    queryWindow,
                    deletionPlan.getRowIntervals());
        for (AuthenticatedSelectiveQueryEngine.PageResult result : pageResults) {
          if (!result.isCommitted()) {
            return encodedFallback(
                aligned ? SELECTIVE_EXECUTION_DECLINED : NON_ALIGNED_LAYOUT,
                result.getFallbackStorageLayout(),
                result.getAvailableCiphertextBytes());
          }
          selectedCiphertextBytes =
              Math.addExact(selectedCiphertextBytes, result.getAuthenticatedCiphertextBytes());
          availableCiphertextBytes =
              Math.addExact(availableCiphertextBytes, result.getAvailableCiphertextBytes());
          openedSegmentCount = Math.addExact(openedSegmentCount, result.getOpenedSegmentCount());
          if (result.getPositionCount() > 0) {
            List<Column> projectedValues = result.getValueColumns().subList(0, paths.size());
            committedBatches.add(
                AuthenticatedQueryDataSet.committedBatch(result.getTimeColumn(), projectedValues));
          }
        }
        chunkIndex += ascending ? 1 : -1;
      }
    } catch (UnsupportedOperationException e) {
      return fallback(UNSUPPORTED_ENCODING);
    }

    if (!ascending) {
      // AuthenticatedQueryDataSet traverses descending batches from the end, so normalize only the
      // descending physical scan. Ascending chunk/page traversal is already globally ordered.
      committedBatches.sort(
          java.util.Comparator.comparingLong(
              AuthenticatedQueryDataSet.CommittedBatch::getFirstTimestamp));
    }
    boolean materialized =
        executionMode == AuthenticatedQueryExecutionMode.FORCE_SELECTED_MATERIALIZE;
    AuthenticatedQueryExecutionReport report =
        AuthenticatedQueryExecutionReport.selective(
            materialized,
            selectedCiphertextBytes,
            availableCiphertextBytes,
            openedSegmentCount,
            fileReader.getAuthenticatedSelectivePhysicalBytesRead());
    QueryDataSet dataSet =
        new AuthenticatedQueryDataSet(
            paths,
            readDataTypes.subList(0, paths.size()),
            committedBatches,
            materialized,
            ascending,
            queryWindow.getPreAppliedOffset());
    return Outcome.executed(dataSet, report);
  }

  private Outcome tryExecuteIndependentSeries(
      List<Path> paths,
      Filter timeFilter,
      TsFileQueryOptions options,
      AuthenticatedQueryExecutionMode executionMode)
      throws IOException {
    boolean ascending = options.getScanOrder() == TsFileQueryOptions.ScanOrder.ASCENDING;
    long rowsPerSeries = saturatedAdd(options.getOffset(), options.getLimit());
    List<TSDataType> dataTypes = new ArrayList<>(paths.size());
    List<List<AuthenticatedQueryDataSet.CommittedBatch>> batchesBySeries =
        new ArrayList<>(paths.size());
    long selectedCiphertextBytes = 0;
    long availableCiphertextBytes = 0;
    long openedSegmentCount = 0;
    try {
      for (Path path : paths) {
        IndependentSeriesScan scan =
            scanIndependentSeries(path, timeFilter, options, ascending, rowsPerSeries);
        if (scan == null) {
          return fallback(CHUNK_LAYOUT_MISMATCH);
        }
        dataTypes.add(scan.dataType);
        batchesBySeries.add(scan.batches);
        selectedCiphertextBytes =
            Math.addExact(selectedCiphertextBytes, scan.authenticatedCiphertextBytes);
        availableCiphertextBytes =
            Math.addExact(availableCiphertextBytes, scan.availableCiphertextBytes);
        openedSegmentCount = Math.addExact(openedSegmentCount, scan.openedSegmentCount);
      }
    } catch (UnsupportedOperationException e) {
      return fallback(UNSUPPORTED_ENCODING);
    }

    boolean materialized =
        executionMode == AuthenticatedQueryExecutionMode.FORCE_SELECTED_MATERIALIZE;
    QueryDataSet dataSet =
        new AuthenticatedMergedQueryDataSet(
            paths, dataTypes, batchesBySeries, materialized, ascending);
    AuthenticatedQueryExecutionReport report =
        AuthenticatedQueryExecutionReport.selective(
            materialized,
            selectedCiphertextBytes,
            availableCiphertextBytes,
            openedSegmentCount,
            fileReader.getAuthenticatedSelectivePhysicalBytesRead());
    return Outcome.executed(dataSet, report);
  }

  private IndependentSeriesScan scanIndependentSeries(
      Path path, Filter timeFilter, TsFileQueryOptions options, boolean ascending, long rowLimit)
      throws IOException {
    Map<String, List<ChunkMetadata>> chunks =
        fileReader.readChunkMetadataInDevice(path.getIDeviceID());
    List<ChunkMetadata> valueChunks = chunks.get(path.getMeasurement());
    if (valueChunks == null || valueChunks.isEmpty()) {
      return null;
    }
    List<ChunkMetadata> timeChunks = chunks.get("");
    boolean aligned = timeChunks != null && !timeChunks.isEmpty();
    if (aligned && timeChunks.size() != valueChunks.size()) {
      return null;
    }
    if (!aligned) {
      timeChunks = valueChunks;
    }
    TSDataType dataType = valueChunks.get(0).getDataType();
    QueryIntents intents =
        queryIntents(
            timeFilter,
            Collections.emptyList(),
            Collections.singletonList(path),
            Collections.singletonList(dataType),
            aligned);
    AuthenticatedQueryWindow queryWindow = new AuthenticatedQueryWindow(0, rowLimit);
    List<AuthenticatedQueryDataSet.CommittedBatch> batches = new ArrayList<>();
    long selectedCiphertextBytes = 0;
    long availableCiphertextBytes = 0;
    long openedSegmentCount = 0;
    int chunkIndex = ascending ? 0 : timeChunks.size() - 1;
    while (chunkIndex >= 0 && chunkIndex < timeChunks.size() && !queryWindow.isDone()) {
      ChunkMetadata timeChunk = timeChunks.get(chunkIndex);
      if (!chunkMatchesTime(timeChunk, intents.timeRanges)) {
        chunkIndex += ascending ? 1 : -1;
        continue;
      }
      ChunkMetadata valueChunk = valueChunks.get(chunkIndex);
      AuthenticatedDeletionPlan deletionPlan =
          aligned
              ? AuthenticatedDeletionPlan.aligned(
                  timeChunk, Collections.singletonList(valueChunk), options.getDeletionIntervals())
              : AuthenticatedDeletionPlan.nonAligned(timeChunk, options.getDeletionIntervals());
      List<AuthenticatedSelectiveQueryEngine.PageResult> results =
          aligned
              ? fileReader.queryAuthenticatedAlignedColumns(
                  timeChunk,
                  Collections.singletonList(valueChunk),
                  intents.timeIntent,
                  intents.valueIntents,
                  ascending,
                  queryWindow,
                  deletionPlan.getRowIntervals(),
                  deletionPlan.getValueIntervals())
              : fileReader.queryAuthenticatedNonAlignedColumn(
                  timeChunk,
                  intents.timeIntent,
                  intents.valueIntents.get(0),
                  ascending,
                  queryWindow,
                  deletionPlan.getRowIntervals());
      for (AuthenticatedSelectiveQueryEngine.PageResult result : results) {
        if (!result.isCommitted()) {
          return null;
        }
        selectedCiphertextBytes =
            Math.addExact(selectedCiphertextBytes, result.getAuthenticatedCiphertextBytes());
        availableCiphertextBytes =
            Math.addExact(availableCiphertextBytes, result.getAvailableCiphertextBytes());
        openedSegmentCount = Math.addExact(openedSegmentCount, result.getOpenedSegmentCount());
        if (result.getPositionCount() > 0) {
          batches.add(
              AuthenticatedQueryDataSet.committedBatch(
                  result.getTimeColumn(), result.getValueColumns()));
        }
      }
      chunkIndex += ascending ? 1 : -1;
    }
    return new IndependentSeriesScan(
        dataType, batches, selectedCiphertextBytes, availableCiphertextBytes, openedSegmentCount);
  }

  private static long saturatedAdd(long left, long right) {
    return Long.MAX_VALUE - left < right ? Long.MAX_VALUE : left + right;
  }

  private static QueryIntents queryIntents(
      Filter timeFilter,
      List<AuthenticatedExpressionAnalyzer.ValuePredicate> valuePredicates,
      List<Path> valuePaths,
      List<TSDataType> valueDataTypes,
      boolean aligned) {
    if (valuePaths.size() != valueDataTypes.size()) {
      throw new IllegalArgumentException();
    }
    QueryIntent.Builder timeIntent = QueryIntent.builder(0).timeColumn();
    List<TimeRange> timeRanges = Collections.emptyList();
    if (timeFilter != null) {
      timeRanges = timeFilter.getTimeRanges();
      for (TimeRange range : timeRanges) {
        timeIntent.addTimeRange(range.getMin(), range.getMax());
      }
    }
    if (!aligned) {
      timeIntent.segmentFeatureFlags(
          SegmentDescriptor.STREAM_ROLE_MASK, SegmentDescriptor.STREAM_ROLE_TIME);
    }
    List<QueryIntent> valueIntents = new ArrayList<>(valuePaths.size());
    for (int columnIndex = 0; columnIndex < valuePaths.size(); columnIndex++) {
      QueryIntent.Builder valueIntent =
          aligned
              ? QueryIntent.builder(0).aligned()
              : QueryIntent.builder(0)
                  .segmentFeatureFlags(
                      SegmentDescriptor.STREAM_ROLE_MASK, SegmentDescriptor.STREAM_ROLE_VALUE);
      Path valuePath = valuePaths.get(columnIndex);
      TSDataType valueDataType = valueDataTypes.get(columnIndex);
      for (AuthenticatedExpressionAnalyzer.ValuePredicate predicate : valuePredicates) {
        if (valuePath.equals(predicate.getPath())) {
          Filter valueFilter = predicate.getFilter();
          valueIntent.valuePredicate(
              QueryIntent.ValuePredicateCapability.ENCODED_COLUMN,
              (column, position) -> satisfiesValue(valueFilter, valueDataType, column, position));
          break;
        }
      }
      valueIntents.add(valueIntent.build());
    }
    return new QueryIntents(
        timeIntent.build(), Collections.unmodifiableList(valueIntents), timeRanges);
  }

  private static boolean supportsValueFilter(Filter filter, TSDataType dataType) {
    if (filter instanceof BinaryLogicalFilter) {
      BinaryLogicalFilter logical = (BinaryLogicalFilter) filter;
      return supportsValueFilter(logical.getLeft(), dataType)
          && supportsValueFilter(logical.getRight(), dataType);
    }
    if (filter instanceof Not) {
      return supportsValueFilter(((Not) filter).getFilter(), dataType);
    }
    switch (dataType) {
      case BOOLEAN:
        return filter instanceof BooleanFilter;
      case INT32:
      case DATE:
        return filter instanceof IntegerFilter;
      case INT64:
      case TIMESTAMP:
        return filter instanceof LongFilter;
      case FLOAT:
        return filter instanceof FloatFilter;
      case DOUBLE:
        return filter instanceof DoubleFilter;
      case TEXT:
      case BLOB:
        return filter instanceof BinaryFilter;
      case STRING:
        return filter instanceof StringFilter;
      default:
        return false;
    }
  }

  private static boolean satisfiesValue(
      Filter filter, TSDataType dataType, Column column, int position) {
    switch (dataType) {
      case BOOLEAN:
        return filter.satisfyBoolean(0, column.getBoolean(position));
      case INT32:
      case DATE:
        return filter.satisfyInteger(0, column.getInt(position));
      case INT64:
      case TIMESTAMP:
        return filter.satisfyLong(0, column.getLong(position));
      case FLOAT:
        return filter.satisfyFloat(0, column.getFloat(position));
      case DOUBLE:
        return filter.satisfyDouble(0, column.getDouble(position));
      case TEXT:
      case STRING:
      case BLOB:
        return filter.satisfyBinary(0, column.getBinary(position));
      default:
        throw new UnsupportedOperationException();
    }
  }

  private Outcome fallback(AuthenticatedQueryExecutionReport.FallbackReason reason) {
    fileReader.recordAuthenticatedQueryFallback();
    return Outcome.fallback(AuthenticatedQueryExecutionReport.fallback(reason));
  }

  private Outcome encodedFallback(
      AuthenticatedQueryExecutionReport.FallbackReason reason,
      AuthenticatedQueryExecutionReport.StorageLayout storageLayout,
      long availableCiphertextBytes) {
    fileReader.recordAuthenticatedQueryFallback();
    return Outcome.fallback(
        AuthenticatedQueryExecutionReport.encodedFallback(
            reason,
            storageLayout,
            availableCiphertextBytes,
            fileReader.getAuthenticatedSelectivePhysicalBytesRead()));
  }

  private static List<ChunkMetadata> chunksAt(
      List<List<ChunkMetadata>> chunksByPath, int chunkIndex) {
    List<ChunkMetadata> selected = new ArrayList<>(chunksByPath.size());
    for (List<ChunkMetadata> chunks : chunksByPath) {
      selected.add(chunks.get(chunkIndex));
    }
    return selected;
  }

  private static boolean chunkMatchesTime(
      ChunkMetadata chunk, List<TimeRange> requestedTimeRanges) {
    if (requestedTimeRanges.isEmpty() || chunk.getStatistics() == null) {
      return true;
    }
    if (chunk.getStatistics().getCount() == 0) {
      return false;
    }
    long start = chunk.getStatistics().getStartTime();
    long end = chunk.getStatistics().getEndTime();
    for (TimeRange range : requestedTimeRanges) {
      if (start <= range.getMax() && range.getMin() <= end) {
        return true;
      }
    }
    return false;
  }

  static final class Outcome {
    private static final Outcome NOT_APPLICABLE = new Outcome(null, null, false);

    private final QueryDataSet dataSet;
    private final AuthenticatedQueryExecutionReport report;
    private final boolean applicable;

    private Outcome(
        QueryDataSet dataSet, AuthenticatedQueryExecutionReport report, boolean applicable) {
      this.dataSet = dataSet;
      this.report = report;
      this.applicable = applicable;
    }

    static Outcome notApplicable() {
      return NOT_APPLICABLE;
    }

    static Outcome executed(QueryDataSet dataSet, AuthenticatedQueryExecutionReport report) {
      if (dataSet == null || report == null) {
        throw new IllegalArgumentException();
      }
      return new Outcome(dataSet, report, true);
    }

    static Outcome fallback(AuthenticatedQueryExecutionReport report) {
      if (report == null) {
        throw new IllegalArgumentException();
      }
      return new Outcome(null, report, true);
    }

    boolean isApplicable() {
      return applicable;
    }

    QueryDataSet getDataSet() {
      return dataSet;
    }

    AuthenticatedQueryExecutionReport getReport() {
      return report;
    }
  }

  static final class CountOutcome {
    private static final CountOutcome NOT_APPLICABLE =
        new CountOutcome(false, false, null, 0, null);
    private static final CountOutcome FALLBACK = new CountOutcome(true, false, null, 0, null);

    private final boolean applicable;
    private final boolean executed;
    private final TSDataType dataType;
    private final long count;
    private final AuthenticatedQueryExecutionReport report;

    private CountOutcome(
        boolean applicable,
        boolean executed,
        TSDataType dataType,
        long count,
        AuthenticatedQueryExecutionReport report) {
      this.applicable = applicable;
      this.executed = executed;
      this.dataType = dataType;
      this.count = count;
      this.report = report;
    }

    private static CountOutcome notApplicable() {
      return NOT_APPLICABLE;
    }

    private static CountOutcome fallback() {
      return FALLBACK;
    }

    private static CountOutcome executed(
        TSDataType dataType, long count, AuthenticatedQueryExecutionReport report) {
      return new CountOutcome(true, true, dataType, count, report);
    }

    boolean isApplicable() {
      return applicable;
    }

    boolean isExecuted() {
      return executed;
    }

    TSDataType getDataType() {
      return dataType;
    }

    long getCount() {
      return count;
    }

    AuthenticatedQueryExecutionReport getReport() {
      return report;
    }
  }

  private static final class QueryIntents {
    private final QueryIntent timeIntent;
    private final List<QueryIntent> valueIntents;
    private final List<TimeRange> timeRanges;

    private QueryIntents(
        QueryIntent timeIntent, List<QueryIntent> valueIntents, List<TimeRange> timeRanges) {
      this.timeIntent = timeIntent;
      this.valueIntents = valueIntents;
      this.timeRanges = timeRanges;
    }
  }

  private static final class IndependentSeriesScan {
    private final TSDataType dataType;
    private final List<AuthenticatedQueryDataSet.CommittedBatch> batches;
    private final long authenticatedCiphertextBytes;
    private final long availableCiphertextBytes;
    private final long openedSegmentCount;

    private IndependentSeriesScan(
        TSDataType dataType,
        List<AuthenticatedQueryDataSet.CommittedBatch> batches,
        long authenticatedCiphertextBytes,
        long availableCiphertextBytes,
        long openedSegmentCount) {
      this.dataType = dataType;
      this.batches = batches;
      this.authenticatedCiphertextBytes = authenticatedCiphertextBytes;
      this.availableCiphertextBytes = availableCiphertextBytes;
      this.openedSegmentCount = openedSegmentCount;
    }
  }
}
