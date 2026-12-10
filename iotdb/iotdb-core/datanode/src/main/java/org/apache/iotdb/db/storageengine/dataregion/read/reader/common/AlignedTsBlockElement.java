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

package org.apache.iotdb.db.storageengine.dataregion.read.reader.common;

import org.apache.tsfile.block.column.Column;
import org.apache.tsfile.read.TimeValuePair;
import org.apache.tsfile.read.common.IBatchDataIterator;
import org.apache.tsfile.read.common.block.TsBlock;
import org.apache.tsfile.read.common.block.TsBlockBuilder;
import org.apache.tsfile.read.common.block.column.DeltaEncodedColumn;
import org.apache.tsfile.read.common.block.column.DictionaryColumn;
import org.apache.tsfile.read.common.block.column.NullColumn;
import org.apache.tsfile.read.common.block.column.RunLengthEncodedColumn;
import org.apache.tsfile.read.common.block.column.SegmentedColumn;
import org.apache.tsfile.read.common.block.column.SegmentedColumnBuilder;
import org.apache.tsfile.utils.TsPrimitiveType;

/** Keeps the source position until a conflicting row requires value materialization. */
final class AlignedTsBlockElement extends Element {
  private final TsBlock block;
  private int position;
  private TimeValuePair materialized;

  AlignedTsBlockElement(TsBlock block, MergeReaderPriority priority) {
    super(block.getTsBlockAlignedRowIterator(), null, priority);
    this.block = block;
  }

  @Override
  public long currTime() {
    return block.getTimeByIndex(position);
  }

  @Override
  public TimeValuePair currPair() {
    return getTimeValuePair();
  }

  @Override
  public TimeValuePair getTimeValuePair() {
    if (materialized == null) {
      materialized =
          new TimeValuePair(
              currTime(),
              new TsPrimitiveType.TsVector(
                  (TsPrimitiveType[]) ((IBatchDataIterator) getReader()).currentValue()));
    }
    return materialized;
  }

  @Override
  public void setTimeValuePair(TimeValuePair pair) {
    materialized = pair;
  }

  @Override
  public boolean hasNext() {
    return position + 1 < block.getPositionCount();
  }

  @Override
  public void next() {
    position++;
    ((IBatchDataIterator) getReader()).next();
    materialized = null;
  }

  boolean canAppend() {
    // updateHeap may have filled NULLs in the cached row from another source.
    return materialized == null;
  }

  int getPosition() {
    return position;
  }

  void appendRangeTo(TsBlockBuilder builder, int start, int length) {
    for (int i = 0; i < block.getValueColumnCount(); i++) {
      Column column = block.getColumn(i);
      if (column instanceof SegmentedColumn
          || column instanceof RunLengthEncodedColumn
          || column instanceof DictionaryColumn
          || column instanceof DeltaEncodedColumn
          || column instanceof NullColumn) {
        ((SegmentedColumnBuilder) builder.getColumnBuilder(i)).appendRange(column, start, length);
      } else {
        for (int p = start; p < start + length; p++) {
          if (column.isNull(p)) {
            builder.getColumnBuilder(i).appendNull();
          } else {
            builder.getColumnBuilder(i).write(column, p);
          }
        }
      }
    }
  }
}
