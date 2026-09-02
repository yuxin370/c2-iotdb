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

package org.apache.iotdb.calc.transformation.dag.column.binary;

import org.apache.iotdb.calc.i18n.CalcMessages;
import org.apache.iotdb.calc.transformation.dag.column.ColumnTransformer;
import org.apache.iotdb.calc.transformation.dag.column.EncodedColumnTransformerUtils;

import org.apache.tsfile.block.column.Column;
import org.apache.tsfile.block.column.ColumnBuilder;
import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.read.common.block.column.DeltaEncodedColumn;
import org.apache.tsfile.read.common.block.column.RunLengthEncodedColumn;
import org.apache.tsfile.read.common.type.Type;

public abstract class ArithmeticBinaryColumnTransformer extends BinaryColumnTransformer {
  protected ArithmeticBinaryColumnTransformer(
      Type returnType, ColumnTransformer leftTransformer, ColumnTransformer rightTransformer) {
    super(returnType, leftTransformer, rightTransformer);
  }

  @Override
  protected void doTransform(
      Column leftColumn, Column rightColumn, ColumnBuilder builder, int positionCount) {
    for (int i = 0; i < positionCount; i++) {
      if (!leftColumn.isNull(i) && !rightColumn.isNull(i)) {
        returnType.writeDouble(
            builder,
            transform(
                leftTransformer.getType().getDouble(leftColumn, i),
                rightTransformer.getType().getDouble(rightColumn, i)));
      } else {
        builder.appendNull();
      }
    }
  }

  @Override
  protected void doTransform(
      Column leftColumn,
      Column rightColumn,
      ColumnBuilder builder,
      int positionCount,
      boolean[] selection) {
    for (int i = 0; i < positionCount; i++) {
      if (selection[i] && !leftColumn.isNull(i) && !rightColumn.isNull(i)) {
        returnType.writeDouble(
            builder,
            transform(
                leftTransformer.getType().getDouble(leftColumn, i),
                rightTransformer.getType().getDouble(rightColumn, i)));
      } else {
        builder.appendNull();
      }
    }
  }

  @Override
  protected void checkType() {
    if (!leftTransformer.isReturnTypeNumeric() || !rightTransformer.isReturnTypeNumeric()) {
      throw new UnsupportedOperationException(CalcMessages.UNSUPPORTED_TYPE_BINARY);
    }
  }

  protected abstract double transform(double d1, double d2);

  @Override
  protected Column transformEncodedColumns(
      Column leftColumn, Column rightColumn, int positionCount) {
    if (rightColumn instanceof RunLengthEncodedColumn) {
      return EncodedColumnTransformerUtils.transformWithScalar(
          leftColumn,
          ((RunLengthEncodedColumn) rightColumn).getValue(),
          false,
          this::transformArithmeticWithScalar);
    }
    if (leftColumn instanceof RunLengthEncodedColumn) {
      return EncodedColumnTransformerUtils.transformWithScalar(
          rightColumn,
          ((RunLengthEncodedColumn) leftColumn).getValue(),
          true,
          this::transformArithmeticWithScalar);
    }
    return EncodedColumnTransformerUtils.transformBinary(
        leftColumn, rightColumn, positionCount, this::transformArithmeticColumns);
  }

  private Column transformArithmeticWithScalar(Column column, Column scalar, boolean scalarIsLeft) {
    if (column instanceof DeltaEncodedColumn) {
      boolean canShift =
          scalarIsLeft ? canShiftRightDelta() || canNegateRightDelta() : canShiftLeftDelta();
      if (canShift) {
        Column shifted =
            tryShiftDeltaWithScalar(
                (DeltaEncodedColumn) column,
                scalar,
                scalarIsLeft,
                scalarIsLeft && canNegateRightDelta());
        if (shifted != null) {
          return shifted;
        }
      }
    }

    return transformScalarValues(column, scalar, scalarIsLeft);
  }

  private Column transformScalarValues(Column column, Column scalar, boolean scalarIsLeft) {
    int positionCount = column.getPositionCount();
    ColumnBuilder builder = returnType.createColumnBuilder(positionCount);
    boolean scalarIsNull = scalar.isNull(0);
    double scalarValue =
        scalarIsNull
            ? 0
            : (scalarIsLeft ? leftTransformer : rightTransformer).getType().getDouble(scalar, 0);
    for (int i = 0; i < positionCount; i++) {
      if (!column.isNull(i) && !scalarIsNull) {
        double leftValue =
            scalarIsLeft ? scalarValue : leftTransformer.getType().getDouble(column, i);
        double rightValue =
            scalarIsLeft ? rightTransformer.getType().getDouble(column, i) : scalarValue;
        returnType.writeDouble(builder, transform(leftValue, rightValue));
      } else {
        builder.appendNull();
      }
    }
    return builder.build();
  }

  private Column tryShiftDeltaWithScalar(
      DeltaEncodedColumn deltaColumn, Column scalar, boolean scalarIsLeft, boolean negateDeltas) {
    if (scalar.isNull(0)) {
      return null;
    }
    Column transformedFirst =
        transformScalarValues(deltaColumn.getRegion(0, 1), scalar, scalarIsLeft);
    DeltaEncodedColumn outputColumn = outputCompatibleDelta(deltaColumn, transformedFirst);
    if (outputColumn == null) {
      return null;
    }
    return (negateDeltas
            ? outputColumn.withNegatedDeltasAndFirstValue(transformedFirst)
            : outputColumn.withShiftedFirstValue(transformedFirst))
        .orElse(null);
  }

  private DeltaEncodedColumn outputCompatibleDelta(
      DeltaEncodedColumn deltaColumn, Column transformedFirst) {
    TSDataType sourceType = deltaColumn.getDataType();
    TSDataType outputType = transformedFirst.getDataType();
    if (sourceType == outputType) {
      return deltaColumn;
    }
    boolean integerSource =
        sourceType == TSDataType.INT32
            || sourceType == TSDataType.DATE
            || sourceType == TSDataType.INT64
            || sourceType == TSDataType.TIMESTAMP;
    if (integerSource && (outputType == TSDataType.FLOAT || outputType == TSDataType.DOUBLE)) {
      try {
        return deltaColumn.toFloatingPoint(outputType, 1, false);
      } catch (IllegalArgumentException ignored) {
        return null;
      }
    }
    return null;
  }

  protected boolean canShiftLeftDelta() {
    return false;
  }

  protected boolean canShiftRightDelta() {
    return false;
  }

  protected boolean canNegateRightDelta() {
    return false;
  }

  private Column transformArithmeticColumns(
      Column leftColumn, Column rightColumn, int positionCount) {
    if (canShiftLeftDelta()
        && leftColumn instanceof DeltaEncodedColumn
        && rightColumn instanceof RunLengthEncodedColumn) {
      Column shifted =
          tryShiftDelta(
              (DeltaEncodedColumn) leftColumn,
              rightColumn,
              leftColumn,
              rightColumn,
              positionCount,
              false);
      if (shifted != null) {
        return shifted;
      }
    }
    if ((canShiftRightDelta() || canNegateRightDelta())
        && rightColumn instanceof DeltaEncodedColumn
        && leftColumn instanceof RunLengthEncodedColumn) {
      Column shifted =
          tryShiftDelta(
              (DeltaEncodedColumn) rightColumn,
              leftColumn,
              leftColumn,
              rightColumn,
              positionCount,
              canNegateRightDelta());
      if (shifted != null) {
        return shifted;
      }
    }
    return transformPlainColumns(leftColumn, rightColumn, positionCount);
  }

  private Column tryShiftDelta(
      DeltaEncodedColumn deltaColumn,
      Column constantColumn,
      Column leftColumn,
      Column rightColumn,
      int positionCount,
      boolean negateDeltas) {
    if (constantColumn.isNull(0)) {
      return null;
    }
    Column transformedFirst =
        transformPlainColumns(leftColumn.getRegion(0, 1), rightColumn.getRegion(0, 1), 1);
    DeltaEncodedColumn outputColumn = outputCompatibleDelta(deltaColumn, transformedFirst);
    if (outputColumn == null) {
      return null;
    }
    return (negateDeltas
            ? outputColumn.withNegatedDeltasAndFirstValue(transformedFirst)
            : outputColumn.withShiftedFirstValue(transformedFirst))
        .map(column -> column.getRegion(0, positionCount))
        .orElse(null);
  }
}
