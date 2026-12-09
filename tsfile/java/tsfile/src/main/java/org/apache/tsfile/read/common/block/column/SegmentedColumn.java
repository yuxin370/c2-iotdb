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
import org.apache.tsfile.read.CompressedDomainReadConfig;
import org.apache.tsfile.utils.Binary;
import org.apache.tsfile.utils.RamUsageEstimator;
import org.apache.tsfile.utils.TsPrimitiveType;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static java.util.Objects.requireNonNull;
import static org.apache.tsfile.read.common.block.column.ColumnUtil.checkArrayRange;
import static org.apache.tsfile.read.common.block.column.ColumnUtil.checkValidPosition;
import static org.apache.tsfile.read.common.block.column.ColumnUtil.checkValidRegion;
import static org.apache.tsfile.utils.RamUsageEstimator.sizeOfIntArray;
import static org.apache.tsfile.utils.RamUsageEstimator.sizeOfObjectArray;

/**
 * A logical column composed of independently encoded segments.
 *
 * <p>The class only describes composition. Each segment keeps its own representation, such as a
 * {@link RunLengthEncodedColumn}, a {@link DictionaryColumn}, or a regular value column. This lets
 * readers and operators preserve encoded regions while falling back to regular columns only for
 * regions that cannot remain encoded.
 */
public final class SegmentedColumn implements Column {

  private static final int INSTANCE_SIZE =
      (int) RamUsageEstimator.shallowSizeOfInstance(SegmentedColumn.class);

  private final TSDataType dataType;
  private Column[] segments;
  private int[] segmentOffsets;
  private int positionCount;
  private long layoutVersion;

  public SegmentedColumn(TSDataType dataType, Column... segments) {
    this.dataType = requireNonNull(dataType);
    replaceSegments(Arrays.asList(requireNonNull(segments)));
  }

  public int getSegmentCount() {
    return segments.length;
  }

  public Column getSegment(int segmentIndex) {
    checkValidPosition(segmentIndex, segments.length);
    return segments[segmentIndex];
  }

  public int getSegmentOffset(int segmentIndex) {
    if (segmentIndex < 0 || segmentIndex > segments.length) {
      throw new IllegalArgumentException(
          Messages.format(
              "error.read.col_util_invalid_position", segmentIndex, segments.length + 1));
    }
    return segmentOffsets[segmentIndex];
  }

  /**
   * Creates a query-local segment locator.
   *
   * <p>The cursor is deliberately not stored in the column: independent operators and concurrent
   * readers can therefore share the encoded column without sharing mutable scan state.
   */
  public Cursor cursor() {
    return new Cursor(CompressedDomainReadConfig.isHintIndexEnabled());
  }

  /** Creates a cursor with an explicit HintIndex mode for the paper's controlled ablation. */
  public Cursor cursor(boolean hintIndexEnabled) {
    return new Cursor(hintIndexEnabled);
  }

  @Override
  public TSDataType getDataType() {
    return dataType;
  }

  @Override
  public ColumnEncoding getEncoding() {
    return ColumnEncoding.SEGMENTED;
  }

  @Override
  public boolean getBoolean(int position) {
    int segmentIndex = getSegmentIndex(position);
    return segments[segmentIndex].getBoolean(position - segmentOffsets[segmentIndex]);
  }

  @Override
  public int getInt(int position) {
    int segmentIndex = getSegmentIndex(position);
    return segments[segmentIndex].getInt(position - segmentOffsets[segmentIndex]);
  }

  @Override
  public long getLong(int position) {
    int segmentIndex = getSegmentIndex(position);
    return segments[segmentIndex].getLong(position - segmentOffsets[segmentIndex]);
  }

  @Override
  public float getFloat(int position) {
    int segmentIndex = getSegmentIndex(position);
    return segments[segmentIndex].getFloat(position - segmentOffsets[segmentIndex]);
  }

  @Override
  public double getDouble(int position) {
    int segmentIndex = getSegmentIndex(position);
    return segments[segmentIndex].getDouble(position - segmentOffsets[segmentIndex]);
  }

  @Override
  public Binary getBinary(int position) {
    int segmentIndex = getSegmentIndex(position);
    return segments[segmentIndex].getBinary(position - segmentOffsets[segmentIndex]);
  }

  @Override
  public Object getObject(int position) {
    int segmentIndex = getSegmentIndex(position);
    return segments[segmentIndex].getObject(position - segmentOffsets[segmentIndex]);
  }

  @Override
  public boolean[] getBooleans() {
    boolean[] values = new boolean[positionCount];
    int output = 0;
    for (Column segment : segments) {
      for (int i = 0; i < segment.getPositionCount(); i++) {
        values[output++] = segment.getBoolean(i);
      }
    }
    return values;
  }

  @Override
  public int[] getInts() {
    int[] values = new int[positionCount];
    int output = 0;
    for (Column segment : segments) {
      for (int i = 0; i < segment.getPositionCount(); i++) {
        values[output++] = segment.getInt(i);
      }
    }
    return values;
  }

  @Override
  public long[] getLongs() {
    long[] values = new long[positionCount];
    int output = 0;
    for (Column segment : segments) {
      for (int i = 0; i < segment.getPositionCount(); i++) {
        values[output++] = segment.getLong(i);
      }
    }
    return values;
  }

  @Override
  public float[] getFloats() {
    float[] values = new float[positionCount];
    int output = 0;
    for (Column segment : segments) {
      for (int i = 0; i < segment.getPositionCount(); i++) {
        values[output++] = segment.getFloat(i);
      }
    }
    return values;
  }

  @Override
  public double[] getDoubles() {
    double[] values = new double[positionCount];
    int output = 0;
    for (Column segment : segments) {
      for (int i = 0; i < segment.getPositionCount(); i++) {
        values[output++] = segment.getDouble(i);
      }
    }
    return values;
  }

  @Override
  public Binary[] getBinaries() {
    Binary[] values = new Binary[positionCount];
    int output = 0;
    for (Column segment : segments) {
      for (int i = 0; i < segment.getPositionCount(); i++) {
        values[output++] = segment.getBinary(i);
      }
    }
    return values;
  }

  @Override
  public Object[] getObjects() {
    Object[] values = new Object[positionCount];
    int output = 0;
    for (Column segment : segments) {
      for (int i = 0; i < segment.getPositionCount(); i++) {
        values[output++] = segment.getObject(i);
      }
    }
    return values;
  }

  @Override
  public TsPrimitiveType getTsPrimitiveType(int position) {
    int segmentIndex = getSegmentIndex(position);
    return segments[segmentIndex].getTsPrimitiveType(position - segmentOffsets[segmentIndex]);
  }

  @Override
  public boolean mayHaveNull() {
    for (Column segment : segments) {
      if (segment.mayHaveNull()) {
        return true;
      }
    }
    return false;
  }

  @Override
  public boolean isNull(int position) {
    int segmentIndex = getSegmentIndex(position);
    return segments[segmentIndex].isNull(position - segmentOffsets[segmentIndex]);
  }

  @Override
  public boolean[] isNull() {
    boolean[] result = new boolean[positionCount];
    for (int segmentIndex = 0; segmentIndex < segments.length; segmentIndex++) {
      Column segment = segments[segmentIndex];
      if (!segment.mayHaveNull()) {
        continue;
      }
      int targetOffset = segmentOffsets[segmentIndex];
      for (int i = 0; i < segment.getPositionCount(); i++) {
        result[targetOffset + i] = segment.isNull(i);
      }
    }
    return result;
  }

  @Override
  public void setNull(int start, int end) {
    if (start < 0 || end < start || end > positionCount) {
      throw new IllegalArgumentException(
          Messages.format(
              "error.read.segmented_col_invalid_null_range", start, end, positionCount));
    }
    if (start == end) {
      return;
    }

    List<Column> newSegments = new ArrayList<>();
    addRegionSegments(newSegments, 0, start, false);
    newSegments.add(NullColumn.create(dataType, end - start));
    if (end < positionCount) {
      addRegionSegments(newSegments, end, positionCount - end, false);
    }
    replaceSegments(newSegments);
  }

  @Override
  public int getPositionCount() {
    return positionCount;
  }

  @Override
  public long getRetainedSizeInBytes() {
    long retainedSize =
        INSTANCE_SIZE + sizeOfObjectArray(segments.length) + sizeOfIntArray(segmentOffsets.length);
    for (Column segment : segments) {
      retainedSize += segment.getRetainedSizeInBytes();
    }
    return retainedSize;
  }

  @Override
  public long getSizeInBytes() {
    long size = 0;
    for (Column segment : segments) {
      size += segment.getSizeInBytes();
    }
    return size;
  }

  @Override
  public Column getRegion(int positionOffset, int length) {
    checkValidRegion(positionCount, positionOffset, length);
    if (positionOffset == 0 && length == positionCount) {
      return this;
    }
    return buildRegion(positionOffset, length, false);
  }

  @Override
  public Column getRegionCopy(int positionOffset, int length) {
    checkValidRegion(positionCount, positionOffset, length);
    return buildRegion(positionOffset, length, true);
  }

  @Override
  public Column subColumn(int fromIndex) {
    return getRegion(fromIndex, positionCount - fromIndex);
  }

  @Override
  public Column subColumnCopy(int fromIndex) {
    return getRegionCopy(fromIndex, positionCount - fromIndex);
  }

  @Override
  public Column getPositions(int[] positions, int offset, int length) {
    return selectPositions(positions, offset, length, false);
  }

  @Override
  public Column copyPositions(int[] positions, int offset, int length) {
    return selectPositions(positions, offset, length, true);
  }

  @Override
  public void reverse() {
    for (Column segment : segments) {
      segment.reverse();
    }
    for (int left = 0, right = segments.length - 1; left < right; left++, right--) {
      Column temporary = segments[left];
      segments[left] = segments[right];
      segments[right] = temporary;
    }
    rebuildOffsets();
  }

  @Override
  public int getInstanceSize() {
    return INSTANCE_SIZE;
  }

  @Override
  public void setPositionCount(int count) {
    if (count < 0) {
      throw new IllegalArgumentException(Messages.get("error.read.col_position_count_negative"));
    }
    if (count == positionCount) {
      return;
    }
    if (count < positionCount) {
      replaceWithRegion(0, count);
      return;
    }

    List<Column> newSegments = new ArrayList<>(Arrays.asList(segments));
    newSegments.add(NullColumn.create(dataType, count - positionCount));
    replaceSegments(newSegments);
  }

  private Column selectPositions(int[] positions, int offset, int length, boolean copy) {
    checkArrayRange(positions, offset, length);
    if (length == 0) {
      return new SegmentedColumn(dataType);
    }

    List<Column> selectedSegments = new ArrayList<>();
    int selectionEnd = offset + length;
    int selectionIndex = offset;
    Cursor cursor = cursor();
    while (selectionIndex < selectionEnd) {
      int sourcePosition = positions[selectionIndex];
      int sourceSegmentIndex = cursor.locate(sourcePosition);
      int groupEnd = selectionIndex + 1;
      while (groupEnd < selectionEnd) {
        int nextPosition = positions[groupEnd];
        checkValidPosition(nextPosition, positionCount);
        if (cursor.locate(nextPosition) != sourceSegmentIndex) {
          break;
        }
        groupEnd++;
      }

      int groupLength = groupEnd - selectionIndex;
      int[] localPositions = new int[groupLength];
      for (int i = 0; i < groupLength; i++) {
        localPositions[i] = positions[selectionIndex + i] - segmentOffsets[sourceSegmentIndex];
      }
      Column sourceSegment = segments[sourceSegmentIndex];
      Column selectedSegment =
          copy
              ? sourceSegment.copyPositions(localPositions, 0, groupLength)
              : sourceSegment.getPositions(localPositions, 0, groupLength);
      addFlattenedSegment(selectedSegments, selectedSegment);
      selectionIndex = groupEnd;
    }
    return buildFromSegments(selectedSegments);
  }

  private Column buildRegion(int positionOffset, int length, boolean copy) {
    List<Column> regionSegments = new ArrayList<>();
    addRegionSegments(regionSegments, positionOffset, length, copy);
    return buildFromSegments(regionSegments);
  }

  private Column buildFromSegments(List<Column> resultSegments) {
    if (resultSegments.isEmpty()) {
      return new SegmentedColumn(dataType);
    }
    if (resultSegments.size() == 1) {
      return resultSegments.get(0);
    }
    return new SegmentedColumn(dataType, resultSegments.toArray(new Column[0]));
  }

  private void replaceWithRegion(int positionOffset, int length) {
    List<Column> regionSegments = new ArrayList<>();
    addRegionSegments(regionSegments, positionOffset, length, false);
    replaceSegments(regionSegments);
  }

  private void addRegionSegments(
      List<Column> target, int positionOffset, int length, boolean copy) {
    if (length == 0) {
      return;
    }
    int end = positionOffset + length;
    int segmentIndex = getSegmentIndex(positionOffset);
    while (positionOffset < end) {
      Column segment = segments[segmentIndex];
      int offsetInSegment = positionOffset - segmentOffsets[segmentIndex];
      int regionLength =
          Math.min(end - positionOffset, segment.getPositionCount() - offsetInSegment);
      Column region =
          copy
              ? segment.getRegionCopy(offsetInSegment, regionLength)
              : segment.getRegion(offsetInSegment, regionLength);
      addFlattenedSegment(target, region);
      positionOffset += regionLength;
      segmentIndex++;
    }
  }

  private void replaceSegments(List<Column> sourceSegments) {
    List<Column> flattenedSegments = new ArrayList<>(sourceSegments.size());
    for (Column segment : sourceSegments) {
      addFlattenedSegment(flattenedSegments, requireNonNull(segment));
    }
    this.segments = flattenedSegments.toArray(new Column[0]);
    rebuildOffsets();
  }

  private void addFlattenedSegment(List<Column> target, Column segment) {
    if (segment.getPositionCount() == 0) {
      return;
    }
    if (segment instanceof SegmentedColumn) {
      SegmentedColumn segmentedColumn = (SegmentedColumn) segment;
      for (int i = 0; i < segmentedColumn.getSegmentCount(); i++) {
        addFlattenedSegment(target, segmentedColumn.getSegment(i));
      }
      return;
    }
    if (!isStorageCompatible(dataType, segment.getDataType())) {
      throw new IllegalArgumentException(
          Messages.format(
              "error.read.segmented_col_type_mismatch", segment.getDataType(), dataType));
    }
    target.add(segment);
  }

  private void rebuildOffsets() {
    segmentOffsets = new int[segments.length + 1];
    long totalPositionCount = 0;
    for (int i = 0; i < segments.length; i++) {
      totalPositionCount += segments[i].getPositionCount();
      if (totalPositionCount > Integer.MAX_VALUE) {
        throw new IllegalArgumentException(
            Messages.format("error.read.col_util_cannot_grow", Integer.MAX_VALUE));
      }
      segmentOffsets[i + 1] = (int) totalPositionCount;
    }
    positionCount = (int) totalPositionCount;
    layoutVersion++;
  }

  private int getSegmentIndex(int position) {
    checkValidPosition(position, positionCount);
    int low = 0;
    int high = segments.length - 1;
    while (low <= high) {
      int middle = (low + high) >>> 1;
      if (position < segmentOffsets[middle]) {
        high = middle - 1;
      } else if (position >= segmentOffsets[middle + 1]) {
        low = middle + 1;
      } else {
        return middle;
      }
    }
    throw new IllegalStateException();
  }

  /** Query-local equivalent of the paper's HintIndex. */
  public final class Cursor {
    private final boolean hintIndexEnabled;
    private int segmentIndex;
    private long observedLayoutVersion = layoutVersion;
    private long lookupCount;
    private long traversalSteps;

    private Cursor(boolean hintIndexEnabled) {
      this.hintIndexEnabled = hintIndexEnabled;
    }

    /** Returns the segment containing {@code position}. */
    public int locate(int position) {
      checkValidPosition(position, positionCount);
      lookupCount++;
      if (observedLayoutVersion != layoutVersion) {
        segmentIndex = 0;
        observedLayoutVersion = layoutVersion;
      }
      if (!hintIndexEnabled) {
        segmentIndex = locateFromBeginning(position);
        return segmentIndex;
      }
      if (containsAndCount(segmentIndex, position)) {
        return segmentIndex;
      }
      int adjacent = segmentIndex + 1;
      if (containsAndCount(adjacent, position)) {
        segmentIndex = adjacent;
        return segmentIndex;
      }
      adjacent = segmentIndex - 1;
      if (containsAndCount(adjacent, position)) {
        segmentIndex = adjacent;
        return segmentIndex;
      }
      segmentIndex = locateByBinarySearch(position);
      return segmentIndex;
    }

    /** Returns the position relative to the segment selected by {@link #locate(int)}. */
    public int offsetInSegment(int position) {
      int locatedSegment = locate(position);
      return position - segmentOffsets[locatedSegment];
    }

    /** Tests nullness while reusing this query-local locator. */
    public boolean isNull(int position) {
      int locatedSegment = locate(position);
      return segments[locatedSegment].isNull(position - segmentOffsets[locatedSegment]);
    }

    /** Reads a row value (or null) with a single segment lookup. */
    public TsPrimitiveType getTsPrimitiveType(int position) {
      int locatedSegment = locate(position);
      Column segment = segments[locatedSegment];
      int offset = position - segmentOffsets[locatedSegment];
      return segment.isNull(offset) ? null : segment.getTsPrimitiveType(offset);
    }

    public boolean isHintIndexEnabled() {
      return hintIndexEnabled;
    }

    public long getLookupCount() {
      return lookupCount;
    }

    public long getTraversalSteps() {
      return traversalSteps;
    }

    private int locateFromBeginning(int position) {
      for (int candidate = 0; candidate < segments.length; candidate++) {
        traversalSteps++;
        if (contains(candidate, position)) {
          return candidate;
        }
      }
      throw new IllegalStateException();
    }

    private int locateByBinarySearch(int position) {
      int low = 0;
      int high = segments.length - 1;
      while (low <= high) {
        int middle = (low + high) >>> 1;
        traversalSteps++;
        if (position < segmentOffsets[middle]) {
          high = middle - 1;
        } else if (position >= segmentOffsets[middle + 1]) {
          low = middle + 1;
        } else {
          return middle;
        }
      }
      throw new IllegalStateException();
    }

    private boolean containsAndCount(int candidateSegment, int position) {
      traversalSteps++;
      return contains(candidateSegment, position);
    }

    private boolean contains(int candidateSegment, int position) {
      return candidateSegment >= 0
          && candidateSegment < segments.length
          && position >= segmentOffsets[candidateSegment]
          && position < segmentOffsets[candidateSegment + 1];
    }
  }

  static boolean isStorageCompatible(TSDataType expected, TSDataType actual) {
    if (expected == actual) {
      return true;
    }
    switch (expected) {
      case DATE:
      case INT32:
        return actual == TSDataType.DATE || actual == TSDataType.INT32;
      case TIMESTAMP:
      case INT64:
        return actual == TSDataType.TIMESTAMP || actual == TSDataType.INT64;
      case TEXT:
      case BLOB:
      case STRING:
      case OBJECT:
        return actual == TSDataType.TEXT
            || actual == TSDataType.BLOB
            || actual == TSDataType.STRING
            || actual == TSDataType.OBJECT;
      default:
        return false;
    }
  }
}
