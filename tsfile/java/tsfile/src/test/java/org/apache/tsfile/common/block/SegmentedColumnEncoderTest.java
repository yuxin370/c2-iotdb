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

package org.apache.tsfile.common.block;

import org.apache.tsfile.block.column.Column;
import org.apache.tsfile.block.column.ColumnEncoding;
import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.read.common.block.column.ColumnEncoder;
import org.apache.tsfile.read.common.block.column.ColumnEncoderFactory;
import org.apache.tsfile.read.common.block.column.IntColumnBuilder;
import org.apache.tsfile.read.common.block.column.SegmentedColumn;
import org.apache.tsfile.read.common.block.column.SegmentedColumnBuilder;

import org.junit.Assert;
import org.junit.Test;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;

public class SegmentedColumnEncoderTest {

  @Test
  public void testRoundTripPreservesSegmentEncodings() throws IOException {
    SegmentedColumnBuilder builder = new SegmentedColumnBuilder(null, 4, TSDataType.INT32);
    builder.writeInt(1);
    builder.writeInt(2);
    builder.appendRepeatedValue(singleIntColumn(7), 4);
    builder.appendNullSegment(2);
    builder.writeInt(9);
    SegmentedColumn input = (SegmentedColumn) builder.build();

    ColumnEncoder encoder = ColumnEncoderFactory.get(ColumnEncoding.SEGMENTED);
    ByteArrayOutputStream byteArrayOutputStream = new ByteArrayOutputStream();
    encoder.writeColumn(new DataOutputStream(byteArrayOutputStream), input);

    Column decoded =
        encoder.readColumn(
            ByteBuffer.wrap(byteArrayOutputStream.toByteArray()),
            TSDataType.INT32,
            input.getPositionCount());

    Assert.assertTrue(decoded instanceof SegmentedColumn);
    SegmentedColumn output = (SegmentedColumn) decoded;
    Assert.assertEquals(4, output.getSegmentCount());
    Assert.assertEquals(ColumnEncoding.INT32_ARRAY, output.getSegment(0).getEncoding());
    Assert.assertEquals(ColumnEncoding.RLE, output.getSegment(1).getEncoding());
    Assert.assertEquals(ColumnEncoding.RLE, output.getSegment(2).getEncoding());
    Assert.assertEquals(ColumnEncoding.INT32_ARRAY, output.getSegment(3).getEncoding());
    Assert.assertEquals(input.getPositionCount(), output.getPositionCount());
    for (int i = 0; i < input.getPositionCount(); i++) {
      Assert.assertEquals(input.isNull(i), output.isNull(i));
      if (!input.isNull(i)) {
        Assert.assertEquals(input.getInt(i), output.getInt(i));
      }
    }
  }

  private static Column singleIntColumn(int value) {
    IntColumnBuilder builder = new IntColumnBuilder(null, 1);
    builder.writeInt(value);
    return builder.build();
  }
}
