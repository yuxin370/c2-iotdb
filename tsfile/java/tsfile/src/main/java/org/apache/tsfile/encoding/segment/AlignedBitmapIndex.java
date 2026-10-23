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

import org.apache.tsfile.encrypt.segment.QueryRequirement;
import org.apache.tsfile.encrypt.segment.SecureFormatError;
import org.apache.tsfile.encrypt.segment.SecureFormatException;

import java.nio.BufferUnderflowException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** Validated rank index over the authenticated aligned-page bitmap. */
public final class AlignedBitmapIndex {

  private static final int RANK_BLOCK_ROWS = 256;

  private final int rowCount;
  private final byte[] bitmap;
  private final int[] blockRanks;

  private AlignedBitmapIndex(int rowCount, byte[] bitmap, int[] blockRanks) {
    this.rowCount = rowCount;
    this.bitmap = bitmap;
    this.blockRanks = blockRanks;
  }

  public static AlignedBitmapIndex parse(ByteBuffer authenticatedBitmap) {
    if (authenticatedBitmap == null) {
      malformed();
    }
    try {
      ByteBuffer input = authenticatedBitmap.slice().order(ByteOrder.BIG_ENDIAN);
      int rowCount = input.getInt();
      if (rowCount < 0 || rowCount > SegmentPolicy.DEFAULT_MAX_LOGICAL_POSITIONS) {
        malformed();
      }
      int byteCount = Math.addExact(rowCount, Byte.SIZE - 1) / Byte.SIZE;
      if (input.remaining() != byteCount) {
        malformed();
      }
      byte[] bitmap = new byte[byteCount];
      input.get(bitmap);
      verifyZeroPadding(rowCount, bitmap);

      int blockCount = Math.addExact(rowCount, RANK_BLOCK_ROWS - 1) / RANK_BLOCK_ROWS;
      int[] ranks = new int[blockCount + 1];
      int rank = 0;
      for (int block = 0; block < blockCount; block++) {
        ranks[block] = rank;
        int start = block * RANK_BLOCK_ROWS;
        rank += countSetBits(bitmap, start, Math.min(rowCount, start + RANK_BLOCK_ROWS));
      }
      ranks[blockCount] = rank;
      return new AlignedBitmapIndex(rowCount, bitmap, ranks);
    } catch (BufferUnderflowException | ArithmeticException e) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT, e);
    }
  }

  public int getRowCount() {
    return rowCount;
  }

  public int getNonNullCount() {
    return blockRanks[blockRanks.length - 1];
  }

  public boolean isNull(int row) {
    checkRow(row);
    return !isSet(bitmap, row);
  }

  /** Returns the first row after the null/non-null run beginning at {@code row}. */
  int runEnd(int row, int endExclusive) {
    checkRow(row);
    if (endExclusive <= row || endExclusive > rowCount) {
      malformed();
    }
    boolean set = isSet(bitmap, row);
    int position = row + 1;
    while (position < endExclusive && (position & (Byte.SIZE - 1)) != 0) {
      if (isSet(bitmap, position) != set) {
        return position;
      }
      position++;
    }
    int expectedByte = set ? 0xFF : 0;
    while (position + Byte.SIZE <= endExclusive
        && Byte.toUnsignedInt(bitmap[position / Byte.SIZE]) == expectedByte) {
      position += Byte.SIZE;
    }
    while (position < endExclusive && isSet(bitmap, position) == set) {
      position++;
    }
    return position;
  }

  /** Number of non-null values in {@code [0, row)}. */
  public int valueOrdinalBefore(int row) {
    if (row < 0 || row > rowCount) {
      malformed();
    }
    int block = row / RANK_BLOCK_ROWS;
    int blockStart = block * RANK_BLOCK_ROWS;
    return blockRanks[block] + countSetBits(bitmap, blockStart, row);
  }

  public ValueRange mapRange(int rowStartInclusive, int rowEndExclusive) {
    if (rowStartInclusive < 0
        || rowStartInclusive > rowEndExclusive
        || rowEndExclusive > rowCount) {
      malformed();
    }
    int start = valueOrdinalBefore(rowStartInclusive);
    return new ValueRange(start, valueOrdinalBefore(rowEndExclusive) - start);
  }

  public List<QueryRequirement.LogicalRange> mapRanges(
      List<QueryRequirement.LogicalRange> rowRanges) {
    if (rowRanges == null) {
      malformed();
    }
    List<QueryRequirement.LogicalRange> values = new ArrayList<>();
    for (QueryRequirement.LogicalRange rows : rowRanges) {
      int rowStart = Math.toIntExact(rows.getStartInclusive());
      int rowEnd = Math.toIntExact(rows.getEndExclusive());
      ValueRange mapped = mapRange(rowStart, rowEnd);
      if (mapped.count == 0) {
        continue;
      }
      long end = Math.addExact((long) mapped.start, mapped.count);
      if (!values.isEmpty() && values.get(values.size() - 1).getEndExclusive() == mapped.start) {
        QueryRequirement.LogicalRange previous = values.remove(values.size() - 1);
        values.add(new QueryRequirement.LogicalRange(previous.getStartInclusive(), end));
      } else {
        values.add(new QueryRequirement.LogicalRange(mapped.start, end));
      }
    }
    return Collections.unmodifiableList(values);
  }

  private void checkRow(int row) {
    if (row < 0 || row >= rowCount) {
      malformed();
    }
  }

  private static void verifyZeroPadding(int rowCount, byte[] bitmap) {
    if (bitmap.length == 0 || rowCount % Byte.SIZE == 0) {
      return;
    }
    int usedBits = rowCount % Byte.SIZE;
    int paddingMask = (1 << (Byte.SIZE - usedBits)) - 1;
    if ((Byte.toUnsignedInt(bitmap[bitmap.length - 1]) & paddingMask) != 0) {
      malformed();
    }
  }

  private static int countSetBits(byte[] bitmap, int start, int end) {
    int count = 0;
    while (start < end && (start & (Byte.SIZE - 1)) != 0) {
      if (isSet(bitmap, start)) {
        count++;
      }
      start++;
    }
    while (start + Byte.SIZE <= end) {
      count += Integer.bitCount(Byte.toUnsignedInt(bitmap[start / Byte.SIZE]));
      start += Byte.SIZE;
    }
    while (start < end) {
      if (isSet(bitmap, start)) {
        count++;
      }
      start++;
    }
    return count;
  }

  private static boolean isSet(byte[] bitmap, int position) {
    return (bitmap[position / Byte.SIZE] & (0x80 >>> (position % Byte.SIZE))) != 0;
  }

  private static void malformed() {
    throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
  }

  public static final class ValueRange {
    private final int start;
    private final int count;

    private ValueRange(int start, int count) {
      this.start = start;
      this.count = count;
    }

    public int getStart() {
      return start;
    }

    public int getCount() {
      return count;
    }
  }
}
