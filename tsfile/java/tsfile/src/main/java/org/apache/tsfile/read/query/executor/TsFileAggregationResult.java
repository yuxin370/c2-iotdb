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

package org.apache.tsfile.read.query.executor;

import org.apache.tsfile.enums.TSDataType;

/** Immutable scalar produced by a TsFile engine aggregation. */
public final class TsFileAggregationResult {

  /** Identifies that the scalar was produced by the production TsFile accumulator path. */
  public enum ExecutionLayer {
    ENGINE
  }

  private final TsFileAggregation aggregation;
  private final TSDataType inputDataType;
  private final long nonNullValueCount;
  private final Object value;

  TsFileAggregationResult(
      TsFileAggregation aggregation,
      TSDataType inputDataType,
      long nonNullValueCount,
      Object value) {
    if (aggregation == null || inputDataType == null || nonNullValueCount < 0) {
      throw new IllegalArgumentException();
    }
    this.aggregation = aggregation;
    this.inputDataType = inputDataType;
    this.nonNullValueCount = nonNullValueCount;
    this.value = value;
  }

  /** Creates an engine COUNT result produced by an authenticated metadata/bitmap scan. */
  public static TsFileAggregationResult authenticatedCount(TSDataType inputDataType, long count) {
    return new TsFileAggregationResult(TsFileAggregation.COUNT, inputDataType, count, count);
  }

  public TsFileAggregation getAggregation() {
    return aggregation;
  }

  public TSDataType getInputDataType() {
    return inputDataType;
  }

  public long getNonNullValueCount() {
    return nonNullValueCount;
  }

  public boolean isNull() {
    return value == null;
  }

  public Object getValue() {
    return value;
  }

  public ExecutionLayer getExecutionLayer() {
    return ExecutionLayer.ENGINE;
  }
}
