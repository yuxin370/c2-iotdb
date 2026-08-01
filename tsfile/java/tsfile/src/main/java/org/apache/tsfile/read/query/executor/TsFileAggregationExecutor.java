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
import org.apache.tsfile.read.common.Field;
import org.apache.tsfile.read.common.RowRecord;
import org.apache.tsfile.read.query.dataset.QueryDataSet;
import org.apache.tsfile.utils.Binary;

import java.io.IOException;
import java.util.List;

/** Executes scalar aggregation inside the TsFile query layer, after reader authentication. */
public final class TsFileAggregationExecutor {

  private TsFileAggregationExecutor() {}

  public static TsFileAggregationResult execute(QueryDataSet dataSet, TsFileAggregation aggregation)
      throws IOException {
    return execute(dataSet, aggregation, null);
  }

  /**
   * Executes an aggregation with an optional public schema type for a physically empty series. The
   * declared type is checked against file metadata whenever the file contains a value chunk.
   */
  public static TsFileAggregationResult execute(
      QueryDataSet dataSet, TsFileAggregation aggregation, TSDataType declaredDataType)
      throws IOException {
    if (dataSet == null
        || aggregation == null
        || dataSet.getDataTypes() == null
        || dataSet.getDataTypes().size() > 1) {
      throw new IllegalArgumentException("single-series aggregation is required");
    }
    List<TSDataType> dataTypes = dataSet.getDataTypes();
    TSDataType observedDataType = dataTypes.isEmpty() ? null : dataTypes.get(0);
    if (observedDataType != null
        && declaredDataType != null
        && observedDataType != declaredDataType) {
      throw new IllegalArgumentException("declared aggregation type does not match file metadata");
    }
    TSDataType dataType = observedDataType == null ? declaredDataType : observedDataType;
    if (dataType == null) {
      throw new IllegalArgumentException("aggregation input type is unavailable");
    }
    if ((aggregation == TsFileAggregation.SUM || aggregation == TsFileAggregation.AVG)
        && !isNumeric(dataType)) {
      throw new IllegalArgumentException("SUM and AVG require a numeric series");
    }

    long count = 0;
    double sum = 0;
    Object extreme = null;
    while (dataSet.hasNext()) {
      RowRecord row = dataSet.next();
      Field field = row.getFields().get(0);
      if (field == null || field.getDataType() == null) {
        continue;
      }
      count = Math.addExact(count, 1);
      if (aggregation == TsFileAggregation.SUM || aggregation == TsFileAggregation.AVG) {
        sum += numericValue(field, dataType);
      } else if (aggregation == TsFileAggregation.MIN || aggregation == TsFileAggregation.MAX) {
        Object candidate = value(field, dataType);
        if (extreme == null
            || (aggregation == TsFileAggregation.MIN
                ? compare(candidate, extreme, dataType) < 0
                : compare(candidate, extreme, dataType) > 0)) {
          extreme = candidate;
        }
      }
    }

    Object result;
    switch (aggregation) {
      case COUNT:
        result = count;
        break;
      case SUM:
        result = sum;
        break;
      case AVG:
        result = count == 0 ? null : sum / count;
        break;
      case MIN:
      case MAX:
        result = extreme;
        break;
      default:
        throw new IllegalStateException();
    }
    return new TsFileAggregationResult(aggregation, dataType, count, result);
  }

  private static boolean isNumeric(TSDataType dataType) {
    return dataType == TSDataType.INT32
        || dataType == TSDataType.INT64
        || dataType == TSDataType.FLOAT
        || dataType == TSDataType.DOUBLE
        || dataType == TSDataType.DATE
        || dataType == TSDataType.TIMESTAMP;
  }

  private static double numericValue(Field field, TSDataType dataType) {
    switch (dataType) {
      case INT32:
      case DATE:
        return field.getIntV();
      case INT64:
      case TIMESTAMP:
        return field.getLongV();
      case FLOAT:
        return field.getFloatV();
      case DOUBLE:
        return field.getDoubleV();
      default:
        throw new IllegalArgumentException("numeric series required");
    }
  }

  private static Object value(Field field, TSDataType dataType) {
    switch (dataType) {
      case INT32:
      case DATE:
        return field.getIntV();
      case INT64:
      case TIMESTAMP:
        return field.getLongV();
      case FLOAT:
        return field.getFloatV();
      case DOUBLE:
        return field.getDoubleV();
      case BOOLEAN:
        return field.getBoolV();
      case TEXT:
      case STRING:
      case BLOB:
        return field.getBinaryV();
      default:
        throw new IllegalArgumentException("unsupported aggregate data type: " + dataType);
    }
  }

  @SuppressWarnings("unchecked")
  private static int compare(Object left, Object right, TSDataType dataType) {
    if (dataType == TSDataType.TEXT
        || dataType == TSDataType.STRING
        || dataType == TSDataType.BLOB) {
      return ((Binary) left).compareTo((Binary) right);
    }
    return ((Comparable<Object>) left).compareTo(right);
  }
}
