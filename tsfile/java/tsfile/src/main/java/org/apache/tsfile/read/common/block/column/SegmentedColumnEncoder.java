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

package org.apache.tsfile.read.common.block.column;

import org.apache.tsfile.block.column.Column;
import org.apache.tsfile.block.column.ColumnEncoding;
import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.i18n.Messages;

import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;

public class SegmentedColumnEncoder implements ColumnEncoder {

  @Override
  public Column readColumn(ByteBuffer input, TSDataType dataType, int positionCount) {
    // Serialized data layout:
    // +---------------+--------------------------------------------------+
    // | segment count | segment position count, encoding, encoded segment |
    // +---------------+--------------------------------------------------+
    // | int           | list[int, byte, bytes]                            |
    // +---------------+--------------------------------------------------+
    int segmentCount = input.getInt();
    if (segmentCount < 0) {
      throw new IllegalArgumentException(
          Messages.format("error.read.segmented_col_negative_segment_count", segmentCount));
    }
    Column[] segments = new Column[segmentCount];
    long decodedPositionCount = 0;
    for (int i = 0; i < segmentCount; i++) {
      int segmentPositionCount = input.getInt();
      if (segmentPositionCount < 0) {
        throw new IllegalArgumentException(
            Messages.format(
                "error.read.segmented_col_negative_segment_position_count",
                segmentPositionCount,
                i));
      }
      ColumnEncoding encoding = ColumnEncoding.deserializeFrom(input);
      segments[i] =
          ColumnEncoderFactory.get(encoding).readColumn(input, dataType, segmentPositionCount);
      decodedPositionCount += segmentPositionCount;
    }
    if (decodedPositionCount != positionCount) {
      throw new IllegalArgumentException(
          Messages.format(
              "error.read.segmented_col_position_count_mismatch",
              decodedPositionCount,
              positionCount));
    }
    return new SegmentedColumn(dataType, segments);
  }

  @Override
  public void writeColumn(DataOutputStream output, Column column) throws IOException {
    if (!(column instanceof SegmentedColumn)) {
      throw new IllegalArgumentException(
          Messages.format(
              "error.read.segmented_col_encoder_type", column.getClass().getSimpleName()));
    }
    SegmentedColumn segmentedColumn = (SegmentedColumn) column;
    output.writeInt(segmentedColumn.getSegmentCount());
    for (int i = 0; i < segmentedColumn.getSegmentCount(); i++) {
      Column segment = segmentedColumn.getSegment(i);
      output.writeInt(segment.getPositionCount());
      segment.getEncoding().serializeTo(output);
      ColumnEncoderFactory.get(segment.getEncoding()).writeColumn(output, segment);
    }
  }
}
