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
import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.file.metadata.IDeviceID;
import org.apache.tsfile.read.controller.CachedChunkLoaderImpl;
import org.apache.tsfile.read.controller.IChunkLoader;
import org.apache.tsfile.read.controller.IMetadataQuerier;
import org.apache.tsfile.read.controller.MetadataQuerierByFileImpl;
import org.apache.tsfile.read.expression.QueryExpression;
import org.apache.tsfile.read.query.dataset.PaginatedQueryDataSet;
import org.apache.tsfile.read.query.dataset.QueryDataSet;
import org.apache.tsfile.read.query.executor.TsFileAggregation;
import org.apache.tsfile.read.query.executor.TsFileAggregationExecutor;
import org.apache.tsfile.read.query.executor.TsFileAggregationResult;
import org.apache.tsfile.read.query.executor.TsFileExecutor;
import org.apache.tsfile.write.schema.MeasurementSchema;

import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import static org.apache.tsfile.read.AuthenticatedQueryExecutionReport.FallbackReason.PARTITION_CONSTRAINT;

public class TsFileReader implements AutoCloseable {

  private TsFileSequenceReader fileReader;
  private IMetadataQuerier metadataQuerier;
  private IChunkLoader chunkLoader;
  private TsFileExecutor tsfileExecutor;
  private AuthenticatedQueryDispatcher authenticatedQueryDispatcher;
  private AuthenticatedFallbackVerifier authenticatedFallbackVerifier;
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
    this.authenticatedQueryDispatcher = new AuthenticatedQueryDispatcher(fileReader);
    this.authenticatedFallbackVerifier = new AuthenticatedFallbackVerifier(fileReader);
  }

  public QueryDataSet query(QueryExpression queryExpression) throws IOException {
    lastQueryExecutionReport =
        fileReader.isAuthenticatedSegmentsEnabled()
            ? AuthenticatedQueryExecutionReport.notExecuted()
            : AuthenticatedQueryExecutionReport.featureOff();
    if (fileReader.isAuthenticatedSegmentsEnabled()) {
      fileReader.beginAuthenticatedSelectiveIo();
    }
    QueryDataSet authenticated =
        tryExecuteAuthenticated(queryExpression, TsFileQueryOptions.builder().build());
    if (authenticated != null) {
      return authenticated;
    }
    if (fileReader.isAuthenticatedSegmentsEnabled()) {
      // The legacy executor is lazy. Authenticate its complete query scope before publishing the
      // handle, but never scan devices and chunks that this expression cannot reach.
      authenticatedFallbackVerifier.verify(queryExpression);
    }
    return tsfileExecutor.execute(queryExpression);
  }

  /**
   * Executes a public query with explicit scan order and pagination. Authenticated scans push the
   * requested window into chunk/page traversal; other paths retain the bounded streaming wrapper.
   */
  public QueryDataSet query(QueryExpression queryExpression, TsFileQueryOptions options)
      throws IOException {
    if (options == null) {
      throw new IllegalArgumentException();
    }
    QueryDataSet source;
    boolean sourceInRequestedOrder;
    if (fileReader.isAuthenticatedSegmentsEnabled()) {
      lastQueryExecutionReport = AuthenticatedQueryExecutionReport.notExecuted();
      fileReader.beginAuthenticatedSelectiveIo();
      source = tryExecuteAuthenticated(queryExpression, options);
      if (source == null) {
        authenticatedFallbackVerifier.verify(queryExpression);
        source = tsfileExecutor.execute(queryExpression);
        sourceInRequestedOrder = options.getScanOrder() == TsFileQueryOptions.ScanOrder.ASCENDING;
      } else {
        sourceInRequestedOrder = true;
      }
    } else {
      lastQueryExecutionReport = AuthenticatedQueryExecutionReport.featureOff();
      source = tsfileExecutor.execute(queryExpression);
      sourceInRequestedOrder = options.getScanOrder() == TsFileQueryOptions.ScanOrder.ASCENDING;
    }
    return new PaginatedQueryDataSet(source, options, sourceInRequestedOrder);
  }

  /** Executes a single-series scalar aggregate in the TsFile query engine. */
  public TsFileAggregationResult aggregate(
      QueryExpression queryExpression, TsFileAggregation aggregation) throws IOException {
    TsFileAggregationResult direct =
        tryAuthenticatedCount(
            queryExpression, aggregation, TsFileQueryOptions.builder().build(), null);
    if (direct != null) {
      return direct;
    }
    return TsFileAggregationExecutor.execute(query(queryExpression), aggregation);
  }

  /**
   * Executes a scalar aggregate with a caller-owned schema type for a physically empty series. If
   * file metadata contains a type, the engine requires it to match the declared type.
   */
  public TsFileAggregationResult aggregate(
      QueryExpression queryExpression, TsFileAggregation aggregation, TSDataType declaredDataType)
      throws IOException {
    TsFileAggregationResult direct =
        tryAuthenticatedCount(
            queryExpression, aggregation, TsFileQueryOptions.builder().build(), declaredDataType);
    if (direct != null) {
      return direct;
    }
    return TsFileAggregationExecutor.execute(query(queryExpression), aggregation, declaredDataType);
  }

  /** Executes a scalar aggregate after applying public ordering/pagination/deletion options. */
  public TsFileAggregationResult aggregate(
      QueryExpression queryExpression, TsFileAggregation aggregation, TsFileQueryOptions options)
      throws IOException {
    TsFileAggregationResult direct =
        tryAuthenticatedCount(queryExpression, aggregation, options, null);
    if (direct != null) {
      return direct;
    }
    return TsFileAggregationExecutor.execute(query(queryExpression, options), aggregation);
  }

  /** Applies public query options before aggregating a possibly physically empty typed series. */
  public TsFileAggregationResult aggregate(
      QueryExpression queryExpression,
      TsFileAggregation aggregation,
      TsFileQueryOptions options,
      TSDataType declaredDataType)
      throws IOException {
    TsFileAggregationResult direct =
        tryAuthenticatedCount(queryExpression, aggregation, options, declaredDataType);
    if (direct != null) {
      return direct;
    }
    return TsFileAggregationExecutor.execute(
        query(queryExpression, options), aggregation, declaredDataType);
  }

  private TsFileAggregationResult tryAuthenticatedCount(
      QueryExpression queryExpression,
      TsFileAggregation aggregation,
      TsFileQueryOptions options,
      TSDataType declaredDataType)
      throws IOException {
    if (aggregation != TsFileAggregation.COUNT || !fileReader.isAuthenticatedSegmentsEnabled()) {
      return null;
    }
    lastQueryExecutionReport = AuthenticatedQueryExecutionReport.notExecuted();
    fileReader.beginAuthenticatedSelectiveIo();
    AuthenticatedQueryDispatcher.CountOutcome outcome =
        authenticatedQueryDispatcher.tryCount(queryExpression, options);
    if (!outcome.isApplicable() || !outcome.isExecuted()) {
      return null;
    }
    if (declaredDataType != null && declaredDataType != outcome.getDataType()) {
      throw new IllegalArgumentException();
    }
    lastQueryExecutionReport =
        outcome.getReport().withReadLayout(fileReader.getAuthenticatedReadLayout());
    return TsFileAggregationResult.authenticatedCount(outcome.getDataType(), outcome.getCount());
  }

  private QueryDataSet tryExecuteAuthenticated(
      QueryExpression queryExpression, TsFileQueryOptions options) throws IOException {
    AuthenticatedQueryDispatcher.Outcome outcome =
        authenticatedQueryDispatcher.tryExecute(queryExpression, options);
    if (!outcome.isApplicable()) {
      return null;
    }
    lastQueryExecutionReport =
        outcome.getReport().withReadLayout(fileReader.getAuthenticatedReadLayout());
    return outcome.getDataSet();
  }

  private QueryDataSet authenticatedFallback(
      AuthenticatedQueryExecutionReport.FallbackReason reason) throws IOException {
    fileReader.recordAuthenticatedQueryFallback();
    // Path selection must not scan the file merely to populate diagnostic counters. The fallback
    // loader records actual work while the normal executor reads the chunks it needs.
    lastQueryExecutionReport = AuthenticatedQueryExecutionReport.fallback(reason);
    return null;
  }

  /** Returns the stable execution mode and fallback reason for the most recent query call. */
  public AuthenticatedQueryExecutionReport getLastQueryExecutionReport() {
    return lastQueryExecutionReport;
  }

  public QueryDataSet query(
      QueryExpression queryExpression, long partitionStartOffset, long partitionEndOffset)
      throws IOException {
    if (fileReader.isAuthenticatedSegmentsEnabled()) {
      authenticatedFallback(PARTITION_CONSTRAINT);
      authenticatedFallbackVerifier.verify(
          queryExpression, partitionStartOffset, partitionEndOffset);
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
}
