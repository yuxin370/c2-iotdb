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

package org.apache.tsfile.read.reader.page;

import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.file.metadata.statistics.Statistics;
import org.apache.tsfile.read.common.BatchData;
import org.apache.tsfile.read.common.block.TsBlock;
import org.apache.tsfile.read.filter.basic.Filter;
import org.apache.tsfile.read.filter.factory.FilterFactory;
import org.apache.tsfile.read.reader.IPageReader;
import org.apache.tsfile.read.reader.series.PaginationController;
import org.apache.tsfile.read.telemetry.QueryExecutionTelemetry;

import java.io.IOException;
import java.io.Serializable;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Optional;
import java.util.function.LongConsumer;

import static org.apache.tsfile.read.reader.series.PaginationController.UNLIMITED_PAGINATION_CONTROLLER;

/**
 * Query-local deferred page bridge.
 *
 * <p>The loader is invoked only after the engine supplies filter, scan order, and pagination. This
 * lets authenticated readers prune ciphertext units before payload authentication while keeping the
 * ordinary {@link IPageReader} contract and query operators unchanged.
 */
public final class LazyEncodedColumnPageReader implements IPageReader {

  @FunctionalInterface
  public interface Loader {
    TsBlock load(
        Filter recordFilter,
        PaginationController paginationController,
        boolean ascending,
        LongConsumer filterRowsRecorder,
        QueryExecutionTelemetry queryTelemetry)
        throws IOException;
  }

  private final List<TSDataType> dataTypes;
  private final Statistics<? extends Serializable> statistics;
  private final Statistics<? extends Serializable> timeStatistics;
  private final List<Statistics<? extends Serializable>> measurementStatistics;
  private final Loader loader;
  private Filter recordFilter;
  private PaginationController paginationController = UNLIMITED_PAGINATION_CONTROLLER;
  private QueryExecutionTelemetry queryTelemetry = QueryExecutionTelemetry.NONE;
  private boolean ascending = true;
  private boolean modified = true;
  private TsBlock loaded;

  public LazyEncodedColumnPageReader(
      List<TSDataType> dataTypes,
      Statistics<? extends Serializable> statistics,
      Statistics<? extends Serializable> timeStatistics,
      List<Statistics<? extends Serializable>> measurementStatistics,
      Loader loader) {
    if (dataTypes == null
        || dataTypes.isEmpty()
        || statistics == null
        || timeStatistics == null
        || measurementStatistics == null
        || measurementStatistics.size() != dataTypes.size()
        || loader == null) {
      throw new IllegalArgumentException("inconsistent lazy encoded page");
    }
    this.dataTypes = Collections.unmodifiableList(new ArrayList<>(dataTypes));
    this.statistics = statistics;
    this.timeStatistics = timeStatistics;
    this.measurementStatistics =
        Collections.unmodifiableList(new ArrayList<>(measurementStatistics));
    this.loader = loader;
  }

  @Override
  public BatchData getAllSatisfiedPageData(boolean ascending) throws IOException {
    setScanOrder(ascending);
    return EncodedColumnPageReader.toBatchData(getAllSatisfiedData(), dataTypes, ascending);
  }

  @Override
  public TsBlock getAllSatisfiedData() throws IOException {
    return getAllSatisfiedData(null);
  }

  @Override
  public TsBlock getAllSatisfiedData(LongConsumer filterRowsRecorder) throws IOException {
    if (loaded == null) {
      loaded =
          loader.load(
              recordFilter, paginationController, ascending, filterRowsRecorder, queryTelemetry);
      if (loaded == null || loaded.getValueColumnCount() != dataTypes.size()) {
        throw new IOException("deferred encoded page returned inconsistent columns");
      }
    }
    return loaded;
  }

  @Override
  public Statistics<? extends Serializable> getStatistics() {
    return statistics;
  }

  @Override
  public Statistics<? extends Serializable> getTimeStatistics() {
    return timeStatistics;
  }

  @Override
  public Optional<Statistics<? extends Serializable>> getMeasurementStatistics(
      int measurementIndex) {
    if (measurementIndex < 0 || measurementIndex >= measurementStatistics.size()) {
      throw new IndexOutOfBoundsException();
    }
    return Optional.of(measurementStatistics.get(measurementIndex));
  }

  @Override
  public boolean hasNullValue(int measurementIndex) {
    return true;
  }

  @Override
  public int getMeasurementCount() {
    return dataTypes.size();
  }

  @Override
  public void addRecordFilter(Filter filter) {
    ensureNotLoaded();
    recordFilter = FilterFactory.and(recordFilter, filter);
  }

  @Override
  public boolean isModified() {
    return modified;
  }

  @Override
  public void setModified(boolean modified) {
    this.modified = modified;
  }

  @Override
  public void initTsBlockBuilder(List<TSDataType> ignored) {
    // The verified encoded columns construct their own representation after selection.
  }

  @Override
  public void setLimitOffset(PaginationController paginationController) {
    ensureNotLoaded();
    this.paginationController = paginationController;
  }

  @Override
  public void setScanOrder(boolean ascending) {
    ensureNotLoaded();
    this.ascending = ascending;
  }

  @Override
  public boolean supportsScanOrderAwarePagination() {
    return true;
  }

  @Override
  public void setQueryExecutionTelemetry(QueryExecutionTelemetry queryTelemetry) {
    ensureNotLoaded();
    this.queryTelemetry = java.util.Objects.requireNonNull(queryTelemetry, "queryTelemetry");
  }

  private void ensureNotLoaded() {
    if (loaded != null) {
      throw new IllegalStateException("encoded page was already loaded");
    }
  }
}
