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
import org.apache.tsfile.utils.Binary;
import org.apache.tsfile.utils.BytesUtils;
import org.apache.tsfile.utils.RamUsageEstimator;
import org.apache.tsfile.utils.TsPrimitiveType;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Optional;

import static java.util.Objects.requireNonNull;
import static org.apache.tsfile.read.common.block.column.ColumnUtil.checkArrayRange;
import static org.apache.tsfile.read.common.block.column.ColumnUtil.checkValidPosition;
import static org.apache.tsfile.read.common.block.column.ColumnUtil.checkValidRegion;
import static org.apache.tsfile.utils.RamUsageEstimator.sizeOfByteArray;

/**
 * A view over one TS_2DIFF pack that keeps the residuals bit-packed.
 *
 * <p>Values are reconstructed lazily from the first value, minimum delta, and packed non-negative
 * residuals. Sequential access reuses the last reconstructed value, so a scan touches each packed
 * delta once without allocating an array of absolute values.
 */
public final class DeltaEncodedColumn implements Column {

  private static final int INSTANCE_SIZE =
      (int) RamUsageEstimator.shallowSizeOfInstance(DeltaEncodedColumn.class);

  private final TSDataType dataType;
  private int arrayOffset;
  private int positionCount;
  private int fullPositionCount;
  private long firstValue;
  private long minDeltaBase;
  private int packWidth;
  private byte[] packedResiduals;
  private final double divisor;
  private final boolean rawFloatingPointBits;
  private int deltaMultiplier;

  private int cachedPosition;
  private int cachedIntValue;
  private long cachedLongValue;
  private volatile SumSummary cachedSumSummary;
  private volatile SelectedSumSummary cachedSelectedSumSummary;

  private DeltaEncodedColumn(
      TSDataType dataType,
      int arrayOffset,
      int positionCount,
      int fullPositionCount,
      long firstValue,
      long minDeltaBase,
      int packWidth,
      byte[] packedResiduals,
      double divisor,
      boolean rawFloatingPointBits,
      int deltaMultiplier) {
    this.dataType = requireNonNull(dataType, "dataType is null");
    validateDataType(dataType);
    checkValidRegion(fullPositionCount, arrayOffset, positionCount);
    if (fullPositionCount < 1) {
      throw new IllegalArgumentException(
          Messages.get("error.read.delta_col_full_position_count_invalid"));
    }
    int primitiveWidth = isIntBacked(dataType) ? Integer.SIZE : Long.SIZE;
    if (packWidth < 0 || packWidth > primitiveWidth) {
      throw new IllegalArgumentException(
          Messages.format("error.read.delta_col_invalid_pack_width", packWidth, primitiveWidth));
    }
    this.packedResiduals = requireNonNull(packedResiduals, "packedResiduals is null");
    int expectedBytes = bytesForBits((long) (fullPositionCount - 1) * packWidth);
    if (this.packedResiduals.length < expectedBytes) {
      throw new IllegalArgumentException(
          Messages.format(
              "error.read.delta_col_residual_bytes_too_short",
              this.packedResiduals.length,
              expectedBytes));
    }
    this.arrayOffset = arrayOffset;
    this.positionCount = positionCount;
    this.fullPositionCount = fullPositionCount;
    this.firstValue = firstValue;
    this.minDeltaBase = minDeltaBase;
    this.packWidth = packWidth;
    if ((dataType == TSDataType.FLOAT || dataType == TSDataType.DOUBLE)
        && !rawFloatingPointBits
        && divisor == 0) {
      throw new IllegalArgumentException("divisor is zero");
    }
    this.divisor = divisor;
    this.rawFloatingPointBits = rawFloatingPointBits;
    if (deltaMultiplier != 1 && deltaMultiplier != -1) {
      throw new IllegalArgumentException("deltaMultiplier must be 1 or -1");
    }
    this.deltaMultiplier = deltaMultiplier;
    resetCache();
  }

  public static DeltaEncodedColumn createInt(
      TSDataType dataType,
      int firstValue,
      int minDeltaBase,
      int packWidth,
      int residualCount,
      byte[] packedResiduals) {
    if (dataType != TSDataType.INT32 && dataType != TSDataType.DATE) {
      throw new IllegalArgumentException(
          Messages.format("error.read.delta_col_invalid_int_type", dataType));
    }
    return new DeltaEncodedColumn(
        dataType,
        0,
        residualCount + 1,
        residualCount + 1,
        firstValue,
        minDeltaBase,
        packWidth,
        packedResiduals,
        1,
        false,
        1);
  }

  public static DeltaEncodedColumn createLong(
      TSDataType dataType,
      long firstValue,
      long minDeltaBase,
      int packWidth,
      int residualCount,
      byte[] packedResiduals) {
    if (dataType != TSDataType.INT64 && dataType != TSDataType.TIMESTAMP) {
      throw new IllegalArgumentException(
          Messages.format("error.read.delta_col_invalid_long_type", dataType));
    }
    return new DeltaEncodedColumn(
        dataType,
        0,
        residualCount + 1,
        residualCount + 1,
        firstValue,
        minDeltaBase,
        packWidth,
        packedResiduals,
        1,
        false,
        1);
  }

  /**
   * Creates a floating-point view over the same integer TS_2DIFF payload.
   *
   * <p>The payload is either divided by {@code divisor}, or interpreted as IEEE-754 bits when
   * {@code rawFloatingPointBits} is true. No absolute-value array is created.
   */
  public DeltaEncodedColumn toFloatingPoint(
      TSDataType floatingPointType, double divisor, boolean rawFloatingPointBits) {
    if ((floatingPointType != TSDataType.FLOAT || !isIntBacked(dataType))
        && (floatingPointType != TSDataType.DOUBLE || isIntBacked(dataType))) {
      throw new IllegalArgumentException(
          Messages.format("error.read.delta_col_unsupported_type", floatingPointType));
    }
    return new DeltaEncodedColumn(
        floatingPointType,
        arrayOffset,
        positionCount,
        fullPositionCount,
        firstValue,
        minDeltaBase,
        packWidth,
        packedResiduals,
        divisor,
        rawFloatingPointBits,
        deltaMultiplier);
  }

  /**
   * Returns a view whose first absolute value is replaced while retaining all packed deltas.
   *
   * <p>This is valid for affine translations such as {@code deltaColumn + constant}. The method
   * returns empty when the transformed first value cannot be represented by the original
   * fixed-point payload, or when the payload stores raw floating-point bits.
   */
  public Optional<DeltaEncodedColumn> withShiftedFirstValue(Column transformedFirstValue) {
    return withTransformedFirstValue(transformedFirstValue, false);
  }

  /**
   * Returns an affine view whose first visible value is replaced and whose logical deltas are
   * negated, while retaining the same bit-packed residual payload.
   *
   * <p>This represents transforms such as {@code constant - deltaColumn}. Raw floating-point bit
   * payloads are not affine numeric encodings and therefore cannot use this view.
   */
  public Optional<DeltaEncodedColumn> withNegatedDeltasAndFirstValue(Column transformedFirstValue) {
    return withTransformedFirstValue(transformedFirstValue, true);
  }

  /**
   * Summarizes all visible values without creating an absolute-value array.
   *
   * <p>Integer packs use the TS_2DIFF weighted-residual identity. Fixed-point floating-point packs
   * are scanned once so that each decoded value is rounded exactly as {@link #getFloat(int)} or
   * {@link #getDouble(int)} would round it. The result for the complete visible view is cached. Raw
   * IEEE-754 bit payloads are not an affine numeric encoding and return {@link Optional#empty()}.
   */
  public Optional<SumSummary> getSumSummary() {
    if (rawFloatingPointBits) {
      return Optional.empty();
    }
    SumSummary result = cachedSumSummary;
    if (result == null) {
      result = computeSumSummary(arrayOffset, positionCount, null, 0);
      cachedSumSummary = result;
    }
    return Optional.of(result);
  }

  /** Summarizes a contiguous region relative to this column's visible view. */
  public Optional<SumSummary> getSumSummary(int positionOffset, int length) {
    checkValidRegion(positionCount, positionOffset, length);
    if (positionOffset == 0 && length == positionCount) {
      return getSumSummary();
    }
    if (rawFloatingPointBits) {
      return Optional.empty();
    }
    return Optional.of(computeSumSummary(arrayOffset + positionOffset, length, null, 0));
  }

  /**
   * Summarizes strictly increasing positions relative to this column's visible view.
   *
   * <p>The selected positions are consumed directly by the weighted-residual formula; bitmap and
   * filter callers therefore do not have to reconstruct absolute values. The array may be retained
   * as a cache identity and must not be modified while this column is in use.
   */
  public Optional<SumSummary> getSumSummary(int[] selectedPositions, int selectedPositionCount) {
    return getSumSummary(selectedPositions, 0, selectedPositionCount);
  }

  /**
   * Summarizes a range of strictly increasing positions without copying the positions array.
   *
   * <p>The array may be retained as a cache identity and must not be modified while this column is
   * in use. Reusing the same array range lets sibling aggregates share the first computed summary
   * in constant time.
   */
  public Optional<SumSummary> getSumSummary(
      int[] selectedPositions, int selectedPositionsOffset, int selectedPositionCount) {
    requireNonNull(selectedPositions, "selectedPositions is null");
    checkArrayRange(selectedPositions, selectedPositionsOffset, selectedPositionCount);
    SelectedSumSummary cached = cachedSelectedSumSummary;
    if (cached != null
        && cached.matches(
            selectedPositions, selectedPositionsOffset, selectedPositionCount)) {
      return Optional.of(cached.summary);
    }
    int previous = -1;
    for (int i = 0; i < selectedPositionCount; i++) {
      int position = selectedPositions[selectedPositionsOffset + i];
      if (position <= previous || position >= positionCount) {
        throw new IllegalArgumentException(
            "selected positions must be strictly increasing and inside the column");
      }
      previous = position;
    }
    if (selectedPositionCount == positionCount) {
      boolean selectAll = true;
      for (int i = 0; i < selectedPositionCount; i++) {
        if (selectedPositions[selectedPositionsOffset + i] != i) {
          selectAll = false;
          break;
        }
      }
      if (selectAll) {
        return getSumSummary();
      }
    }
    if (rawFloatingPointBits && selectedPositionCount > 0) {
      return Optional.empty();
    }
    SumSummary summary =
        computeSumSummary(
            arrayOffset,
            selectedPositionCount,
            selectedPositions,
            selectedPositionsOffset);
    cachedSelectedSumSummary =
        new SelectedSumSummary(
            selectedPositions, selectedPositionsOffset, selectedPositionCount, summary);
    return Optional.of(summary);
  }

  private Optional<DeltaEncodedColumn> withTransformedFirstValue(
      Column transformedFirstValue, boolean negateDeltas) {
    requireNonNull(transformedFirstValue, "transformedFirstValue is null");
    if (positionCount == 0
        || transformedFirstValue.getPositionCount() != 1
        || transformedFirstValue.isNull(0)
        || transformedFirstValue.getDataType() != dataType
        || rawFloatingPointBits) {
      return Optional.empty();
    }

    long shiftedFirstValue;
    int transformedDeltaMultiplier = negateDeltas ? -deltaMultiplier : deltaMultiplier;
    int prefixMultiplier = transformedDeltaMultiplier * deltaMultiplier;
    switch (dataType) {
      case INT32:
      case DATE:
        int currentInt = getFullInt(arrayOffset);
        int targetInt = transformedFirstValue.getInt(0);
        shiftedFirstValue = targetInt - prefixMultiplier * (currentInt - (int) firstValue);
        break;
      case INT64:
      case TIMESTAMP:
        long currentLong = getFullLong(arrayOffset);
        long targetLong = transformedFirstValue.getLong(0);
        shiftedFirstValue = targetLong - prefixMultiplier * (currentLong - firstValue);
        break;
      case FLOAT:
        Optional<Integer> targetFloatPayload = encodeFloat(transformedFirstValue.getFloat(0));
        if (!targetFloatPayload.isPresent()) {
          return Optional.empty();
        }
        shiftedFirstValue =
            targetFloatPayload.get()
                - prefixMultiplier * (getFullInt(arrayOffset) - (int) firstValue);
        break;
      case DOUBLE:
        Optional<Long> targetDoublePayload = encodeDouble(transformedFirstValue.getDouble(0));
        if (!targetDoublePayload.isPresent()) {
          return Optional.empty();
        }
        shiftedFirstValue =
            targetDoublePayload.get() - prefixMultiplier * (getFullLong(arrayOffset) - firstValue);
        break;
      default:
        return Optional.empty();
    }
    return Optional.of(
        new DeltaEncodedColumn(
            dataType,
            arrayOffset,
            positionCount,
            fullPositionCount,
            shiftedFirstValue,
            minDeltaBase,
            packWidth,
            packedResiduals,
            divisor,
            false,
            transformedDeltaMultiplier));
  }

  @Override
  public TSDataType getDataType() {
    return dataType;
  }

  @Override
  public ColumnEncoding getEncoding() {
    return ColumnEncoding.DELTA;
  }

  @Override
  public int getInt(int position) {
    checkValidPosition(position, positionCount);
    if (!isIntegerType(dataType)) {
      throw new UnsupportedOperationException(getClass().getName());
    }
    return getFullInt(arrayOffset + position);
  }

  @Override
  public long getLong(int position) {
    checkValidPosition(position, positionCount);
    if (isIntegerType(dataType)) {
      return getFullInt(arrayOffset + position);
    }
    if (dataType != TSDataType.INT64 && dataType != TSDataType.TIMESTAMP) {
      throw new UnsupportedOperationException(getClass().getName());
    }
    return getFullLong(arrayOffset + position);
  }

  @Override
  public float getFloat(int position) {
    checkValidPosition(position, positionCount);
    if (dataType != TSDataType.FLOAT) {
      return getInt(position);
    }
    int value = getFullInt(arrayOffset + position);
    return rawFloatingPointBits ? Float.intBitsToFloat(value) : (float) (value / divisor);
  }

  @Override
  public double getDouble(int position) {
    checkValidPosition(position, positionCount);
    if (dataType == TSDataType.DOUBLE) {
      long value = getFullLong(arrayOffset + position);
      return rawFloatingPointBits ? Double.longBitsToDouble(value) : value / divisor;
    }
    if (dataType == TSDataType.FLOAT) {
      return getFloat(position);
    }
    return isIntegerType(dataType) ? getInt(position) : getLong(position);
  }

  @Override
  public Binary getBinary(int position) {
    return new Binary(String.valueOf(getObject(position)), StandardCharsets.UTF_8);
  }

  @Override
  public Object getObject(int position) {
    switch (dataType) {
      case INT32:
      case DATE:
        return getInt(position);
      case INT64:
      case TIMESTAMP:
        return getLong(position);
      case FLOAT:
        return getFloat(position);
      case DOUBLE:
        return getDouble(position);
      default:
        throw new UnsupportedOperationException(getClass().getName());
    }
  }

  @Override
  public int[] getInts() {
    int[] values = new int[positionCount];
    for (int i = 0; i < positionCount; i++) {
      values[i] = getInt(i);
    }
    return values;
  }

  @Override
  public long[] getLongs() {
    long[] values = new long[positionCount];
    for (int i = 0; i < positionCount; i++) {
      values[i] = getLong(i);
    }
    return values;
  }

  @Override
  public float[] getFloats() {
    float[] values = new float[positionCount];
    for (int i = 0; i < positionCount; i++) {
      values[i] = getFloat(i);
    }
    return values;
  }

  @Override
  public double[] getDoubles() {
    double[] values = new double[positionCount];
    for (int i = 0; i < positionCount; i++) {
      values[i] = getDouble(i);
    }
    return values;
  }

  @Override
  public Binary[] getBinaries() {
    Binary[] values = new Binary[positionCount];
    for (int i = 0; i < positionCount; i++) {
      values[i] = getBinary(i);
    }
    return values;
  }

  @Override
  public Object[] getObjects() {
    Object[] values = new Object[positionCount];
    for (int i = 0; i < positionCount; i++) {
      values[i] = getObject(i);
    }
    return values;
  }

  @Override
  public TsPrimitiveType getTsPrimitiveType(int position) {
    switch (dataType) {
      case INT32:
      case DATE:
        return new TsPrimitiveType.TsInt(getInt(position), dataType);
      case INT64:
      case TIMESTAMP:
        return new TsPrimitiveType.TsLong(getLong(position));
      case FLOAT:
        return new TsPrimitiveType.TsFloat(getFloat(position));
      case DOUBLE:
        return new TsPrimitiveType.TsDouble(getDouble(position));
      default:
        throw new UnsupportedOperationException(getClass().getName());
    }
  }

  @Override
  public boolean mayHaveNull() {
    return false;
  }

  @Override
  public boolean isNull(int position) {
    checkValidPosition(position, positionCount);
    return false;
  }

  @Override
  public boolean[] isNull() {
    return new boolean[positionCount];
  }

  @Override
  public void setNull(int start, int end) {
    throw new UnsupportedOperationException(
        Messages.get("error.read.delta_col_set_null_unsupported"));
  }

  @Override
  public int getPositionCount() {
    return positionCount;
  }

  @Override
  public long getRetainedSizeInBytes() {
    return INSTANCE_SIZE + sizeOfByteArray(packedResiduals.length);
  }

  @Override
  public long getSizeInBytes() {
    return (isIntBacked(dataType) ? Integer.BYTES * 2L : Long.BYTES * 2L)
        + bytesForBits((long) Math.max(positionCount - 1, 0) * packWidth);
  }

  @Override
  public Column getRegion(int positionOffset, int length) {
    checkValidRegion(positionCount, positionOffset, length);
    if (positionOffset == 0 && length == positionCount) {
      return this;
    }
    return new DeltaEncodedColumn(
        dataType,
        arrayOffset + positionOffset,
        length,
        fullPositionCount,
        firstValue,
        minDeltaBase,
        packWidth,
        packedResiduals,
        divisor,
        rawFloatingPointBits,
        deltaMultiplier);
  }

  @Override
  public Column getRegionCopy(int positionOffset, int length) {
    checkValidRegion(positionCount, positionOffset, length);
    return new DeltaEncodedColumn(
        dataType,
        arrayOffset + positionOffset,
        length,
        fullPositionCount,
        firstValue,
        minDeltaBase,
        packWidth,
        Arrays.copyOf(packedResiduals, packedResiduals.length),
        divisor,
        rawFloatingPointBits,
        deltaMultiplier);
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
    checkArrayRange(positions, offset, length);
    for (int i = 0; i < length; i++) {
      checkValidPosition(positions[offset + i], positionCount);
    }
    return DictionaryColumn.create(length, this, positions, offset);
  }

  @Override
  public Column copyPositions(int[] positions, int offset, int length) {
    checkArrayRange(positions, offset, length);
    if (dataType == TSDataType.FLOAT) {
      float[] values = new float[length];
      for (int i = 0; i < length; i++) {
        values[i] = getFloat(positions[offset + i]);
      }
      return new FloatColumn(length, Optional.empty(), values);
    }
    if (dataType == TSDataType.DOUBLE) {
      double[] values = new double[length];
      for (int i = 0; i < length; i++) {
        values[i] = getDouble(positions[offset + i]);
      }
      return new DoubleColumn(length, Optional.empty(), values);
    }
    if (isIntegerType(dataType)) {
      int[] values = new int[length];
      for (int i = 0; i < length; i++) {
        values[i] = getInt(positions[offset + i]);
      }
      return new IntColumn(length, Optional.empty(), values, dataType);
    }

    long[] values = new long[length];
    for (int i = 0; i < length; i++) {
      values[i] = getLong(positions[offset + i]);
    }
    return new LongColumn(length, Optional.empty(), values);
  }

  @Override
  public void reverse() {
    if (isIntBacked(dataType)) {
      int[] values = new int[positionCount];
      for (int i = 0; i < positionCount; i++) {
        values[i] = getFullInt(arrayOffset + i);
      }
      reverse(values);
      replaceWithIntValues(values);
    } else {
      long[] values = new long[positionCount];
      for (int i = 0; i < positionCount; i++) {
        values[i] = getFullLong(arrayOffset + i);
      }
      reverse(values);
      replaceWithLongValues(values);
    }
  }

  @Override
  public int getInstanceSize() {
    return INSTANCE_SIZE;
  }

  @Override
  public void setPositionCount(int count) {
    if (count < 0 || count > positionCount) {
      throw new IllegalArgumentException(
          Messages.format("error.read.delta_col_invalid_position_count", count, positionCount));
    }
    if (positionCount != count) {
      positionCount = count;
      cachedSumSummary = null;
      cachedSelectedSumSummary = null;
    }
    if (cachedPosition >= arrayOffset + positionCount) {
      resetCache();
    }
  }

  int getArrayOffset() {
    return arrayOffset;
  }

  int getFullPositionCount() {
    return fullPositionCount;
  }

  long getFirstValue() {
    return firstValue;
  }

  long getMinDeltaBase() {
    return minDeltaBase;
  }

  int getPackWidth() {
    return packWidth;
  }

  byte[] getPackedResiduals() {
    return packedResiduals;
  }

  double getDivisor() {
    return divisor;
  }

  boolean usesRawFloatingPointBits() {
    return rawFloatingPointBits;
  }

  int getDeltaMultiplier() {
    return deltaMultiplier;
  }

  DeltaEncodedColumn withDeltaMultiplier(int serializedDeltaMultiplier) {
    if (serializedDeltaMultiplier == deltaMultiplier) {
      return this;
    }
    return new DeltaEncodedColumn(
        dataType,
        arrayOffset,
        positionCount,
        fullPositionCount,
        firstValue,
        minDeltaBase,
        packWidth,
        packedResiduals,
        divisor,
        rawFloatingPointBits,
        serializedDeltaMultiplier);
  }

  private int getFullInt(int targetPosition) {
    if (targetPosition < cachedPosition) {
      resetCache();
    }
    while (cachedPosition < targetPosition) {
      int residual = BytesUtils.bytesToInt(packedResiduals, cachedPosition * packWidth, packWidth);
      cachedIntValue += deltaMultiplier * ((int) minDeltaBase + residual);
      cachedPosition++;
    }
    return cachedIntValue;
  }

  private long getFullLong(int targetPosition) {
    if (targetPosition < cachedPosition) {
      resetCache();
    }
    while (cachedPosition < targetPosition) {
      long residual =
          BytesUtils.bytesToLong(packedResiduals, cachedPosition * packWidth, packWidth);
      cachedLongValue += deltaMultiplier * (minDeltaBase + residual);
      cachedPosition++;
    }
    return cachedLongValue;
  }

  private SumSummary computeSumSummary(
      int firstSelectedPosition,
      int selectedPositionCount,
      int[] selectedPositions,
      int selectedPositionsOffset) {
    if (selectedPositionCount == 0) {
      return new SumSummary(0, 0, SumCalculation.PACK_FORMULA);
    }
    if (dataType == TSDataType.FLOAT || dataType == TSDataType.DOUBLE) {
      return computeValueScanSum(
          firstSelectedPosition,
          selectedPositionCount,
          selectedPositions,
          selectedPositionsOffset,
          SumCalculation.FIXED_POINT_VALUE_SCAN);
    }
    return computeWeightedDeltaSum(
        firstSelectedPosition,
        selectedPositionCount,
        selectedPositions,
        selectedPositionsOffset);
  }

  private SumSummary computeWeightedDeltaSum(
      int firstSelectedPosition,
      int selectedPositionCount,
      int[] selectedPositions,
      int selectedPositionsOffset) {
    int maximumSelectedPosition =
        selectedPositionAt(
            firstSelectedPosition,
            selectedPositions,
            selectedPositionsOffset,
            selectedPositionCount - 1);
    long selectedPositionSum = 0;
    for (int i = 0; i < selectedPositionCount; i++) {
      selectedPositionSum +=
          selectedPositionAt(
              firstSelectedPosition, selectedPositions, selectedPositionsOffset, i);
    }

    double weightedResidualSum = 0;
    int selectedIndex = 0;
    if (isIntBacked(dataType)) {
      int current = (int) firstValue;
      for (int residualIndex = 0; residualIndex < maximumSelectedPosition; residualIndex++) {
        while (selectedIndex < selectedPositionCount
            && selectedPositionAt(
                    firstSelectedPosition,
                    selectedPositions,
                    selectedPositionsOffset,
                    selectedIndex)
                <= residualIndex) {
          selectedIndex++;
        }
        int residual = BytesUtils.bytesToInt(packedResiduals, residualIndex * packWidth, packWidth);
        try {
          int delta = Math.addExact((int) minDeltaBase, residual);
          int signedDelta = deltaMultiplier == 1 ? delta : Math.negateExact(delta);
          current = Math.addExact(current, signedDelta);
        } catch (ArithmeticException ignored) {
          return computeValueScanSum(
              firstSelectedPosition,
              selectedPositionCount,
              selectedPositions,
              selectedPositionsOffset,
              SumCalculation.OVERFLOW_SAFE_VALUE_SCAN);
        }
        weightedResidualSum += (double) (selectedPositionCount - selectedIndex) * residual;
      }
      double sum =
          selectedPositionCount * (double) (int) firstValue
              + deltaMultiplier
                  * ((int) minDeltaBase * (double) selectedPositionSum + weightedResidualSum);
      return new SumSummary(selectedPositionCount, sum, SumCalculation.PACK_FORMULA);
    }

    long current = firstValue;
    for (int residualIndex = 0; residualIndex < maximumSelectedPosition; residualIndex++) {
      while (selectedIndex < selectedPositionCount
          && selectedPositionAt(
                  firstSelectedPosition,
                  selectedPositions,
                  selectedPositionsOffset,
                  selectedIndex)
              <= residualIndex) {
        selectedIndex++;
      }
      long residual = BytesUtils.bytesToLong(packedResiduals, residualIndex * packWidth, packWidth);
      try {
        long delta = Math.addExact(minDeltaBase, residual);
        long signedDelta = deltaMultiplier == 1 ? delta : Math.negateExact(delta);
        current = Math.addExact(current, signedDelta);
      } catch (ArithmeticException ignored) {
        return computeValueScanSum(
            firstSelectedPosition,
            selectedPositionCount,
            selectedPositions,
            selectedPositionsOffset,
            SumCalculation.OVERFLOW_SAFE_VALUE_SCAN);
      }
      weightedResidualSum += (double) (selectedPositionCount - selectedIndex) * residual;
    }
    double sum =
        selectedPositionCount * (double) firstValue
            + deltaMultiplier * (minDeltaBase * (double) selectedPositionSum + weightedResidualSum);
    return new SumSummary(selectedPositionCount, sum, SumCalculation.PACK_FORMULA);
  }

  private SumSummary computeValueScanSum(
      int firstSelectedPosition,
      int selectedPositionCount,
      int[] selectedPositions,
      int selectedPositionsOffset,
      SumCalculation calculation) {
    int maximumSelectedPosition =
        selectedPositionAt(
            firstSelectedPosition,
            selectedPositions,
            selectedPositionsOffset,
            selectedPositionCount - 1);
    int selectedIndex = 0;
    double sum = 0;
    if (isIntBacked(dataType)) {
      int current = (int) firstValue;
      for (int position = 0; position <= maximumSelectedPosition; position++) {
        if (position > 0) {
          int residual =
              BytesUtils.bytesToInt(packedResiduals, (position - 1) * packWidth, packWidth);
          current += deltaMultiplier * ((int) minDeltaBase + residual);
        }
        if (position
            == selectedPositionAt(
                firstSelectedPosition,
                selectedPositions,
                selectedPositionsOffset,
                selectedIndex)) {
          sum += dataType == TSDataType.FLOAT ? (float) (current / divisor) : current;
          selectedIndex++;
          if (selectedIndex == selectedPositionCount) {
            break;
          }
        }
      }
    } else {
      long current = firstValue;
      for (int position = 0; position <= maximumSelectedPosition; position++) {
        if (position > 0) {
          long residual =
              BytesUtils.bytesToLong(packedResiduals, (position - 1) * packWidth, packWidth);
          current += deltaMultiplier * (minDeltaBase + residual);
        }
        if (position
            == selectedPositionAt(
                firstSelectedPosition,
                selectedPositions,
                selectedPositionsOffset,
                selectedIndex)) {
          sum += dataType == TSDataType.DOUBLE ? current / divisor : current;
          selectedIndex++;
          if (selectedIndex == selectedPositionCount) {
            break;
          }
        }
      }
    }
    return new SumSummary(selectedPositionCount, sum, calculation);
  }

  private int selectedPositionAt(
      int firstSelectedPosition,
      int[] selectedPositions,
      int selectedPositionsOffset,
      int selectedIndex) {
    return selectedPositions == null
        ? firstSelectedPosition + selectedIndex
        : firstSelectedPosition + selectedPositions[selectedPositionsOffset + selectedIndex];
  }

  private void resetCache() {
    cachedPosition = 0;
    cachedIntValue = (int) firstValue;
    cachedLongValue = firstValue;
  }

  private Optional<Integer> encodeFloat(float value) {
    double payload = (double) value * divisor;
    if (!Double.isFinite(payload)
        || payload != Math.rint(payload)
        || payload < Integer.MIN_VALUE
        || payload > Integer.MAX_VALUE) {
      return Optional.empty();
    }
    int encoded = (int) payload;
    return Float.compare((float) (encoded / divisor), value) == 0
        ? Optional.of(encoded)
        : Optional.empty();
  }

  private Optional<Long> encodeDouble(double value) {
    double payload = value * divisor;
    if (!Double.isFinite(payload)
        || payload != Math.rint(payload)
        || payload < Long.MIN_VALUE
        || payload > Long.MAX_VALUE) {
      return Optional.empty();
    }
    long encoded = (long) payload;
    return Double.compare(encoded / divisor, value) == 0 ? Optional.of(encoded) : Optional.empty();
  }

  private void replaceWithIntValues(int[] values) {
    arrayOffset = 0;
    positionCount = values.length;
    fullPositionCount = Math.max(values.length, 1);
    firstValue = values.length == 0 ? 0 : values[0];
    packWidth = Integer.SIZE;
    minDeltaBase = minimumIntDelta(values);
    deltaMultiplier = 1;
    packedResiduals = new byte[Math.max(values.length - 1, 0) * Integer.BYTES];
    for (int i = 1; i < values.length; i++) {
      int residual = values[i] - values[i - 1] - (int) minDeltaBase;
      BytesUtils.intToBytes(residual, packedResiduals, (i - 1) * Integer.SIZE, Integer.SIZE);
    }
    cachedSumSummary = null;
    cachedSelectedSumSummary = null;
    resetCache();
  }

  private void replaceWithLongValues(long[] values) {
    arrayOffset = 0;
    positionCount = values.length;
    fullPositionCount = Math.max(values.length, 1);
    firstValue = values.length == 0 ? 0 : values[0];
    packWidth = Long.SIZE;
    minDeltaBase = minimumLongDelta(values);
    deltaMultiplier = 1;
    packedResiduals = new byte[Math.max(values.length - 1, 0) * Long.BYTES];
    for (int i = 1; i < values.length; i++) {
      long residual = values[i] - values[i - 1] - minDeltaBase;
      BytesUtils.longToBytes(residual, packedResiduals, (i - 1) * Long.SIZE, Long.SIZE);
    }
    cachedSumSummary = null;
    cachedSelectedSumSummary = null;
    resetCache();
  }

  private static final class SelectedSumSummary {
    private final int[] selectedPositions;
    private final int selectedPositionsOffset;
    private final int selectedPositionCount;
    private final SumSummary summary;

    private SelectedSumSummary(
        int[] selectedPositions,
        int selectedPositionsOffset,
        int selectedPositionCount,
        SumSummary summary) {
      this.selectedPositions = selectedPositions;
      this.selectedPositionsOffset = selectedPositionsOffset;
      this.selectedPositionCount = selectedPositionCount;
      this.summary = summary;
    }

    private boolean matches(int[] positions, int offset, int positionCount) {
      return positions == selectedPositions
          && offset == selectedPositionsOffset
          && positionCount == selectedPositionCount;
    }
  }

  /** Immutable SUM/COUNT metadata computed directly from one TS_2DIFF pack. */
  public static final class SumSummary {
    private final long count;
    private final double sum;
    private final SumCalculation calculation;

    private SumSummary(long count, double sum, SumCalculation calculation) {
      this.count = count;
      this.sum = sum;
      this.calculation = calculation;
    }

    public long getCount() {
      return count;
    }

    public double getSum() {
      return sum;
    }

    public SumCalculation getCalculation() {
      return calculation;
    }
  }

  /** Describes how a pack summary preserved the column's primitive arithmetic semantics. */
  public enum SumCalculation {
    PACK_FORMULA,
    FIXED_POINT_VALUE_SCAN,
    OVERFLOW_SAFE_VALUE_SCAN
  }

  private static int minimumIntDelta(int[] values) {
    if (values.length < 2) {
      return 0;
    }
    int minimum = Integer.MAX_VALUE;
    for (int i = 1; i < values.length; i++) {
      minimum = Math.min(minimum, values[i] - values[i - 1]);
    }
    return minimum;
  }

  private static long minimumLongDelta(long[] values) {
    if (values.length < 2) {
      return 0;
    }
    long minimum = Long.MAX_VALUE;
    for (int i = 1; i < values.length; i++) {
      minimum = Math.min(minimum, values[i] - values[i - 1]);
    }
    return minimum;
  }

  private static void reverse(int[] values) {
    for (int left = 0, right = values.length - 1; left < right; left++, right--) {
      int temporary = values[left];
      values[left] = values[right];
      values[right] = temporary;
    }
  }

  private static void reverse(long[] values) {
    for (int left = 0, right = values.length - 1; left < right; left++, right--) {
      long temporary = values[left];
      values[left] = values[right];
      values[right] = temporary;
    }
  }

  private static boolean isIntegerType(TSDataType dataType) {
    return dataType == TSDataType.INT32 || dataType == TSDataType.DATE;
  }

  private static boolean isIntBacked(TSDataType dataType) {
    return isIntegerType(dataType) || dataType == TSDataType.FLOAT;
  }

  private static void validateDataType(TSDataType dataType) {
    if (!isIntBacked(dataType)
        && dataType != TSDataType.INT64
        && dataType != TSDataType.TIMESTAMP
        && dataType != TSDataType.DOUBLE) {
      throw new IllegalArgumentException(
          Messages.format("error.read.delta_col_unsupported_type", dataType));
    }
  }

  private static int bytesForBits(long bits) {
    return (int) ((bits + Byte.SIZE - 1) / Byte.SIZE);
  }
}
