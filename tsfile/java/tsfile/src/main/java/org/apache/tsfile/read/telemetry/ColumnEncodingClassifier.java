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

package org.apache.tsfile.read.telemetry;

import org.apache.tsfile.block.column.Column;
import org.apache.tsfile.read.common.block.column.DeltaEncodedColumn;
import org.apache.tsfile.read.common.block.column.DictionaryColumn;
import org.apache.tsfile.read.common.block.column.RunLengthEncodedColumn;
import org.apache.tsfile.read.common.block.column.SegmentedColumn;

import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Set;

/** Central, telemetry-only classification of compressed column representations. */
public final class ColumnEncodingClassifier {

  private ColumnEncodingClassifier() {}

  public static Set<String> encodedTypes(Column column) {
    if (column == null) {
      return Collections.emptySet();
    }
    Set<String> result = new LinkedHashSet<>();
    collect(column, result);
    return result;
  }

  private static void collect(Column column, Set<String> result) {
    if (column instanceof SegmentedColumn) {
      SegmentedColumn segmented = (SegmentedColumn) column;
      for (int index = 0; index < segmented.getSegmentCount(); index++) {
        collect(segmented.getSegment(index), result);
      }
    } else if (column instanceof RunLengthEncodedColumn) {
      result.add("RLE");
    } else if (column instanceof DictionaryColumn) {
      DictionaryColumn dictionary = (DictionaryColumn) column;
      if (dictionary.getDictionary() instanceof DeltaEncodedColumn) {
        result.add("TS_2DIFF");
      } else {
        result.add("DICTIONARY");
      }
    } else if (column instanceof DeltaEncodedColumn) {
      result.add("TS_2DIFF");
    }
  }
}
