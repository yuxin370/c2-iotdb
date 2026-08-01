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

import org.apache.tsfile.annotations.TsFileApi;
import org.apache.tsfile.encoding.segment.QueryIntent;
import org.apache.tsfile.encrypt.segment.AuthenticatedQueryExecutionMode;
import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.exception.filter.QueryFilterOptimizationException;
import org.apache.tsfile.file.metadata.ChunkMetadata;
import org.apache.tsfile.file.metadata.IDeviceID;
import org.apache.tsfile.read.common.Path;
import org.apache.tsfile.read.common.RowRecord;
import org.apache.tsfile.read.common.TimeRange;
import org.apache.tsfile.read.controller.CachedChunkLoaderImpl;
import org.apache.tsfile.read.controller.IChunkLoader;
import org.apache.tsfile.read.controller.IMetadataQuerier;
import org.apache.tsfile.read.controller.MetadataQuerierByFileImpl;
import org.apache.tsfile.read.expression.IExpression;
import org.apache.tsfile.read.expression.QueryExpression;
import org.apache.tsfile.read.expression.impl.GlobalTimeExpression;
import org.apache.tsfile.read.expression.util.ExpressionOptimizer;
import org.apache.tsfile.read.query.dataset.AuthenticatedQueryDataSet;
import org.apache.tsfile.read.query.dataset.QueryDataSet;
import org.apache.tsfile.read.query.executor.TsFileAggregation;
import org.apache.tsfile.read.query.executor.TsFileAggregationExecutor;
import org.apache.tsfile.read.query.executor.TsFileAggregationResult;
import org.apache.tsfile.read.query.executor.TsFileExecutor;
import org.apache.tsfile.write.schema.MeasurementSchema;

import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import static org.apache.tsfile.read.AuthenticatedQueryExecutionReport.FallbackReason.CHUNK_LAYOUT_MISMATCH;
import static org.apache.tsfile.read.AuthenticatedQueryExecutionReport.FallbackReason.CROSS_DEVICE_SELECTION;
import static org.apache.tsfile.read.AuthenticatedQueryExecutionReport.FallbackReason.DELETION_REQUIRES_MATERIALIZATION;
import static org.apache.tsfile.read.AuthenticatedQueryExecutionReport.FallbackReason.FORCED_ALL_MATERIALIZATION;
import static org.apache.tsfile.read.AuthenticatedQueryExecutionReport.FallbackReason.NON_ALIGNED_LAYOUT;
import static org.apache.tsfile.read.AuthenticatedQueryExecutionReport.FallbackReason.OPERATOR_REQUIRES_MATERIALIZATION;
import static org.apache.tsfile.read.AuthenticatedQueryExecutionReport.FallbackReason.PARTITION_CONSTRAINT;
import static org.apache.tsfile.read.AuthenticatedQueryExecutionReport.FallbackReason.SELECTIVE_EXECUTION_DECLINED;
import static org.apache.tsfile.read.AuthenticatedQueryExecutionReport.FallbackReason.UNSUPPORTED_ENCODING;

public class TsFileReader implements AutoCloseable {

  private TsFileSequenceReader fileReader;
  private IMetadataQuerier metadataQuerier;
  private IChunkLoader chunkLoader;
  private TsFileExecutor tsfileExecutor;
  private AuthenticatedQueryExecutionReport lastQueryExecutionReport =
      AuthenticatedQueryExecutionReport.notExecuted();

  @TsFileApi
  public TsFileReader(File file) throws IOException {
    this(new TsFileSequenceReader(file.getPath()));
  }

  /** Constructor, create ReadOnlyTsFile with {@link TsFileSequenceReader}. */
  public TsFileReader(TsFileSequenceReader fileReader) throws IOException {
    this.fileReader = fileReader;
    this.metadataQuerier = new MetadataQuerierByFileImpl(fileReader);
    this.chunkLoader = new CachedChunkLoaderImpl(fileReader);
    this.tsfileExecutor = new TsFileExecutor(metadataQuerier, chunkLoader);
  }

  public QueryDataSet query(QueryExpression queryExpression) throws IOException {
    lastQueryExecutionReport =
        fileReader.isAuthenticatedSegmentsEnabled()
            ? AuthenticatedQueryExecutionReport.notExecuted()
            : AuthenticatedQueryExecutionReport.featureOff();
    QueryDataSet authenticated = tryExecuteAuthenticatedAligned(queryExpression);
    if (authenticated != null) {
      return authenticated;
    }
    if (fileReader.isAuthenticatedSegmentsEnabled()) {
      // A fallback may otherwise return a lazy data set before a later page authenticates. Verify
      // the complete committed generation before publishing any fallback data-set handle.
      fileReader.verifyAllAuthenticatedPages();
    }
    return tsfileExecutor.execute(queryExpression);
  }

  /**
   * Executes a public query with explicit scan order and pagination. Non-default options are
   * applied inside the reader only after the complete authenticated result has been committed.
   */
  public QueryDataSet query(QueryExpression queryExpression, TsFileQueryOptions options)
      throws IOException {
    if (options == null) {
      throw new IllegalArgumentException();
    }
    boolean hasDeletions = !options.getDeletionIntervals().isEmpty();
    QueryDataSet source;
    if (hasDeletions && fileReader.isAuthenticatedSegmentsEnabled()) {
      authenticatedFallback(DELETION_REQUIRES_MATERIALIZATION);
      // Deletion metadata is trusted by the caller but is not allowed to bypass v5 verification.
      fileReader.verifyAllAuthenticatedPages();
      source = tsfileExecutor.execute(queryExpression);
    } else {
      source = query(queryExpression);
    }
    List<RowRecord> rows = new ArrayList<>();
    while (source.hasNext()) {
      RowRecord row = source.next();
      if (!isDeleted(row.getTimestamp(), options.getDeletionIntervals())) {
        rows.add(row);
      }
    }
    rows.sort(
        options.getScanOrder() == TsFileQueryOptions.ScanOrder.ASCENDING
            ? java.util.Comparator.comparingLong(RowRecord::getTimestamp)
            : java.util.Comparator.comparingLong(RowRecord::getTimestamp).reversed());
    long start = Math.min(options.getOffset(), rows.size());
    long selectedCount = Math.min(options.getLimit(), rows.size() - start);
    long end = start + selectedCount;
    List<RowRecord> selected =
        new ArrayList<>(rows.subList(Math.toIntExact(start), Math.toIntExact(end)));
    if (fileReader.isAuthenticatedSegmentsEnabled()
        && lastQueryExecutionReport.getMode()
            == AuthenticatedQueryExecutionReport.Mode.AUTHENTICATED_SELECTIVE_DIRECT) {
      lastQueryExecutionReport =
          AuthenticatedQueryExecutionReport.selective(
              true,
              lastQueryExecutionReport.getSelectedCiphertextBytes(),
              lastQueryExecutionReport.getAvailableCiphertextBytes(),
              lastQueryExecutionReport.getOpenedSegmentCount());
    }
    return new MaterializedQueryDataSet(
        source.getPaths(), source.getDataTypes(), selected, options.getScanOrder());
  }

  /** Executes a single-series scalar aggregate in the TsFile query engine. */
  public TsFileAggregationResult aggregate(
      QueryExpression queryExpression, TsFileAggregation aggregation) throws IOException {
    return TsFileAggregationExecutor.execute(query(queryExpression), aggregation);
  }

  /**
   * Executes a scalar aggregate with a caller-owned schema type for a physically empty series. If
   * file metadata contains a type, the engine requires it to match the declared type.
   */
  public TsFileAggregationResult aggregate(
      QueryExpression queryExpression, TsFileAggregation aggregation, TSDataType declaredDataType)
      throws IOException {
    return TsFileAggregationExecutor.execute(query(queryExpression), aggregation, declaredDataType);
  }

  /** Executes a scalar aggregate after applying public ordering/pagination/deletion options. */
  public TsFileAggregationResult aggregate(
      QueryExpression queryExpression, TsFileAggregation aggregation, TsFileQueryOptions options)
      throws IOException {
    return TsFileAggregationExecutor.execute(query(queryExpression, options), aggregation);
  }

  /** Applies public query options before aggregating a possibly physically empty typed series. */
  public TsFileAggregationResult aggregate(
      QueryExpression queryExpression,
      TsFileAggregation aggregation,
      TsFileQueryOptions options,
      TSDataType declaredDataType)
      throws IOException {
    return TsFileAggregationExecutor.execute(
        query(queryExpression, options), aggregation, declaredDataType);
  }

  private QueryDataSet tryExecuteAuthenticatedAligned(QueryExpression queryExpression)
      throws IOException {
    if (!fileReader.isAuthenticatedSegmentsEnabled()
        || queryExpression == null
        || queryExpression.getSelectedSeries() == null
        || queryExpression.getSelectedSeries().isEmpty()) {
      return null;
    }
    AuthenticatedQueryExecutionMode executionMode = fileReader.getAuthenticatedQueryExecutionMode();
    if (executionMode == AuthenticatedQueryExecutionMode.FORCE_ALL_MATERIALIZE) {
      return authenticatedFallback(FORCED_ALL_MATERIALIZATION);
    }
    List<Path> paths = queryExpression.getSelectedSeries();
    GlobalTimeExpression globalTimeExpression = null;
    if (queryExpression.hasQueryFilter()) {
      IExpression expression = queryExpression.getExpression();
      try {
        IExpression optimized =
            expression instanceof GlobalTimeExpression
                ? expression
                : ExpressionOptimizer.getInstance().optimize(expression.clone(), paths);
        if (!(optimized instanceof GlobalTimeExpression)) {
          return authenticatedFallback(OPERATOR_REQUIRES_MATERIALIZATION);
        }
        globalTimeExpression = (GlobalTimeExpression) optimized;
      } catch (QueryFilterOptimizationException | UnsupportedOperationException e) {
        return authenticatedFallback(OPERATOR_REQUIRES_MATERIALIZATION);
      }
    }
    IDeviceID device = paths.get(0).getIDeviceID();
    for (Path path : paths) {
      if (!device.equals(path.getIDeviceID())) {
        return authenticatedFallback(CROSS_DEVICE_SELECTION);
      }
    }
    Map<String, List<ChunkMetadata>> chunks = fileReader.readChunkMetadataInDevice(device);
    List<ChunkMetadata> timeChunks = chunks.get("");
    if (timeChunks == null || timeChunks.isEmpty()) {
      return authenticatedFallback(NON_ALIGNED_LAYOUT);
    }
    if (hasDeletions(timeChunks)) {
      return authenticatedFallback(DELETION_REQUIRES_MATERIALIZATION);
    }
    List<List<ChunkMetadata>> valueChunksByPath = new ArrayList<>(paths.size());
    List<TSDataType> valueDataTypes = new ArrayList<>(paths.size());
    for (Path path : paths) {
      List<ChunkMetadata> valueChunks = chunks.get(path.getMeasurement());
      if (valueChunks == null || valueChunks.size() != timeChunks.size()) {
        return authenticatedFallback(CHUNK_LAYOUT_MISMATCH);
      }
      if (hasDeletions(valueChunks)) {
        return authenticatedFallback(DELETION_REQUIRES_MATERIALIZATION);
      }
      valueChunksByPath.add(valueChunks);
      valueDataTypes.add(valueChunks.get(0).getDataType());
    }
    QueryIntent.Builder timeIntent = QueryIntent.builder(0).timeColumn();
    if (globalTimeExpression != null) {
      List<TimeRange> timeRanges = globalTimeExpression.getFilter().getTimeRanges();
      for (TimeRange range : timeRanges) {
        timeIntent.addTimeRange(range.getMin(), range.getMax());
      }
    }
    QueryIntent valueIntent = QueryIntent.builder(0).aligned().build();
    List<AuthenticatedQueryDataSet.CommittedBatch> committedBatches = new ArrayList<>();
    long selectedCiphertextBytes = 0;
    long availableCiphertextBytes = 0;
    long openedSegmentCount = 0;
    try {
      for (int chunkIndex = 0; chunkIndex < timeChunks.size(); chunkIndex++) {
        List<ChunkMetadata> selectedValueChunks = new ArrayList<>(paths.size());
        for (List<ChunkMetadata> valueChunks : valueChunksByPath) {
          selectedValueChunks.add(valueChunks.get(chunkIndex));
        }
        List<TsFileSequenceReader.AuthenticatedAlignedPageResult> pageResults =
            fileReader.queryAuthenticatedAlignedColumns(
                timeChunks.get(chunkIndex), selectedValueChunks, timeIntent.build(), valueIntent);
        for (TsFileSequenceReader.AuthenticatedAlignedPageResult result : pageResults) {
          if (!result.isCommitted()) {
            return authenticatedFallback(SELECTIVE_EXECUTION_DECLINED);
          }
          selectedCiphertextBytes =
              Math.addExact(selectedCiphertextBytes, result.getAuthenticatedCiphertextBytes());
          availableCiphertextBytes =
              Math.addExact(availableCiphertextBytes, result.getAvailableCiphertextBytes());
          openedSegmentCount = Math.addExact(openedSegmentCount, result.getOpenedSegmentCount());
          committedBatches.add(
              AuthenticatedQueryDataSet.committedBatch(
                  result.getTimeColumn(), result.getValueColumns()));
        }
      }
    } catch (UnsupportedOperationException e) {
      return authenticatedFallback(UNSUPPORTED_ENCODING);
    }
    committedBatches.sort(
        java.util.Comparator.comparingLong(
            AuthenticatedQueryDataSet.CommittedBatch::getFirstTimestamp));
    boolean materialized =
        executionMode == AuthenticatedQueryExecutionMode.FORCE_SELECTED_MATERIALIZE;
    lastQueryExecutionReport =
        AuthenticatedQueryExecutionReport.selective(
            materialized, selectedCiphertextBytes, availableCiphertextBytes, openedSegmentCount);
    return new AuthenticatedQueryDataSet(paths, valueDataTypes, committedBatches, materialized);
  }

  private QueryDataSet authenticatedFallback(
      AuthenticatedQueryExecutionReport.FallbackReason reason) throws IOException {
    fileReader.recordAuthenticatedQueryFallback();
    TsFileSequenceReader.AuthenticatedCiphertextInventory inventory =
        fileReader.authenticatedCiphertextInventory();
    lastQueryExecutionReport =
        AuthenticatedQueryExecutionReport.fallback(
            reason,
            inventory.getCiphertextBytes(),
            inventory.getCiphertextBytes(),
            inventory.getSegmentCount());
    return null;
  }

  /** Returns the stable execution mode and fallback reason for the most recent query call. */
  public AuthenticatedQueryExecutionReport getLastQueryExecutionReport() {
    return lastQueryExecutionReport;
  }

  private static boolean hasDeletions(List<ChunkMetadata> chunks) {
    for (ChunkMetadata chunk : chunks) {
      if (chunk.getDeleteIntervalList() != null && !chunk.getDeleteIntervalList().isEmpty()) {
        return true;
      }
    }
    return false;
  }

  private static boolean isDeleted(long timestamp, List<TimeRange> intervals) {
    for (TimeRange interval : intervals) {
      if (timestamp < interval.getMin()) {
        return false;
      }
      if (interval.contains(timestamp)) {
        return true;
      }
    }
    return false;
  }

  public QueryDataSet query(
      QueryExpression queryExpression, long partitionStartOffset, long partitionEndOffset)
      throws IOException {
    if (fileReader.isAuthenticatedSegmentsEnabled()) {
      authenticatedFallback(PARTITION_CONSTRAINT);
      fileReader.verifyAllAuthenticatedPages();
    } else {
      lastQueryExecutionReport = AuthenticatedQueryExecutionReport.featureOff();
    }
    return tsfileExecutor.execute(queryExpression, partitionStartOffset, partitionEndOffset);
  }

  public List<String> getAllDeviceIds() throws IOException {
    List<IDeviceID> deviceIDList = fileReader.getAllDevices();
    List<String> deviceIds = new ArrayList<>(deviceIDList.size());
    for (IDeviceID deviceID : deviceIDList) {
      deviceIds.add(deviceID.toString());
    }
    return deviceIds;
  }

  public List<MeasurementSchema> getMeasurement(IDeviceID deviceID) throws IOException {
    Map<String, TSDataType> measurementMap = fileReader.getMeasurement(deviceID);
    return measurementMap.entrySet().stream()
        .map(entry -> new MeasurementSchema(entry.getKey(), entry.getValue()))
        .collect(Collectors.toList());
  }

  @Override
  @TsFileApi
  public void close() throws IOException {
    fileReader.close();
  }

  private static final class MaterializedQueryDataSet extends QueryDataSet {
    private final List<RowRecord> rows;
    private int index;

    private MaterializedQueryDataSet(
        List<Path> paths,
        List<TSDataType> dataTypes,
        List<RowRecord> rows,
        TsFileQueryOptions.ScanOrder scanOrder) {
      super(paths, dataTypes, scanOrder == TsFileQueryOptions.ScanOrder.ASCENDING);
      this.rows = Collections.unmodifiableList(new ArrayList<>(rows));
    }

    @Override
    public boolean hasNextWithoutConstraint() {
      return index < rows.size();
    }

    @Override
    public RowRecord nextWithoutConstraint() {
      if (!hasNextWithoutConstraint()) {
        throw new IllegalStateException("No materialized row remains");
      }
      return rows.get(index++);
    }
  }
}
