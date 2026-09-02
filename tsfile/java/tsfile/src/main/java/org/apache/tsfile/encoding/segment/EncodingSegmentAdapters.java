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

import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.file.metadata.enums.TSEncoding;

/** Shared production dispatch for the frozen CCDB-AS-1.0 encoding adapters. */
public final class EncodingSegmentAdapters {

  private EncodingSegmentAdapters() {}

  public static EncodingSegmentAdapter create(
      TSEncoding encoding, TSDataType dataType, boolean aligned, boolean timeColumn) {
    if (encoding == null || dataType == null) {
      return null;
    }
    switch (encoding) {
      case PLAIN:
        return PlainSegmentAdapter.isSupported(dataType)
            ? new PlainSegmentAdapter(dataType, aligned, timeColumn)
            : null;
      case TS_2DIFF:
        return isNumericSegmentType(dataType)
            ? new Ts2DiffSegmentAdapter(dataType, aligned, timeColumn)
            : null;
      case RLE:
        return (dataType == TSDataType.BOOLEAN || isNumericSegmentType(dataType))
            ? new RleSegmentAdapter(dataType, aligned, timeColumn)
            : null;
      case DICTIONARY:
        return !timeColumn && (dataType == TSDataType.TEXT || dataType == TSDataType.STRING)
            ? new DictionarySegmentAdapter(dataType, aligned)
            : null;
      default:
        return null;
    }
  }

  private static boolean isNumericSegmentType(TSDataType dataType) {
    return dataType == TSDataType.INT32
        || dataType == TSDataType.DATE
        || dataType == TSDataType.INT64
        || dataType == TSDataType.TIMESTAMP
        || dataType == TSDataType.FLOAT
        || dataType == TSDataType.DOUBLE;
  }
}
