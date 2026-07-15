/*
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements.  See the NOTICE file
 * distributed with this work for transformeral information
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

package org.apache.iotdb.db.queryengine.transformation.dag.column.binary;

import org.apache.iotdb.calc.transformation.dag.column.binary.ArithmeticAdditionColumnTransformer;
import org.apache.iotdb.calc.transformation.dag.column.binary.ArithmeticDivisionColumnTransformer;
import org.apache.iotdb.calc.transformation.dag.column.binary.ArithmeticModuloColumnTransformer;
import org.apache.iotdb.calc.transformation.dag.column.binary.ArithmeticMultiplicationColumnTransformer;
import org.apache.iotdb.calc.transformation.dag.column.binary.ArithmeticSubtractionColumnTransformer;
import org.apache.iotdb.calc.transformation.dag.column.binary.BinaryColumnTransformer;
import org.apache.iotdb.calc.transformation.dag.column.binary.CompareEqualToColumnTransformer;
import org.apache.iotdb.calc.transformation.dag.column.binary.CompareGreaterEqualColumnTransformer;
import org.apache.iotdb.calc.transformation.dag.column.binary.CompareGreaterThanColumnTransformer;
import org.apache.iotdb.calc.transformation.dag.column.binary.CompareLessEqualColumnTransformer;
import org.apache.iotdb.calc.transformation.dag.column.binary.CompareNonEqualColumnTransformer;
import org.apache.iotdb.calc.transformation.dag.column.leaf.IdentityColumnTransformer;

import org.apache.tsfile.block.column.Column;
import org.apache.tsfile.block.column.ColumnBuilder;
import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.read.common.block.TsBlock;
import org.apache.tsfile.read.common.block.TsBlockBuilder;
import org.apache.tsfile.read.common.block.column.DeltaEncodedColumn;
import org.apache.tsfile.read.common.block.column.DictionaryColumn;
import org.apache.tsfile.read.common.block.column.IntColumn;
import org.apache.tsfile.read.common.block.column.RunLengthEncodedColumn;
import org.apache.tsfile.read.common.block.column.SegmentedColumn;
import org.apache.tsfile.read.common.block.column.TimeColumn;
import org.apache.tsfile.read.common.block.column.TimeColumnBuilder;
import org.apache.tsfile.read.common.type.Type;
import org.apache.tsfile.read.common.type.TypeFactory;
import org.apache.tsfile.utils.BytesUtils;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;

import java.util.Arrays;
import java.util.Optional;

public class ArithmeticAndCompareBinaryColumnTransformerTest {

  private static final Type returnType = TypeFactory.getType(TSDataType.INT32);

  private static final Type booleanType = TypeFactory.getType(TSDataType.BOOLEAN);

  private static final int POSITION_COUNT = 4;

  private static final int[] leftInput = new int[] {1, 2, 3, 4};

  private static final int[] rightInput = new int[] {1, 2, 3, 4};

  private static IdentityColumnTransformer leftOperand;

  private static IdentityColumnTransformer rightOperand;

  @Before
  public void setUp() {
    TsBlockBuilder builder =
        new TsBlockBuilder(POSITION_COUNT, Arrays.asList(TSDataType.INT32, TSDataType.INT32));
    TimeColumnBuilder timeColumnBuilder = builder.getTimeColumnBuilder();
    ColumnBuilder leftColumnBuilder = builder.getColumnBuilder(0);
    ColumnBuilder rightColumnBuilder = builder.getColumnBuilder(1);
    for (int i = 0; i < POSITION_COUNT; i++) {
      timeColumnBuilder.writeLong(i);
      leftColumnBuilder.writeInt(leftInput[i]);
      rightColumnBuilder.writeInt(rightInput[i]);
      builder.declarePosition();
    }
    TsBlock tsBlock = builder.build();
    leftOperand = new IdentityColumnTransformer(returnType, 0);
    rightOperand = new IdentityColumnTransformer(returnType, 1);
    leftOperand.addReferenceCount();
    rightOperand.addReferenceCount();
    leftOperand.initFromTsBlock(tsBlock);
    rightOperand.initFromTsBlock(tsBlock);
  }

  @Test
  public void testAddition() {
    BinaryColumnTransformer transformer =
        new ArithmeticAdditionColumnTransformer(returnType, leftOperand, rightOperand);
    transformer.addReferenceCount();
    transformer.evaluate();
    Column res = transformer.getColumn();
    Assert.assertEquals(POSITION_COUNT, res.getPositionCount());
    for (int i = 0; i < POSITION_COUNT; i++) {
      Assert.assertEquals(leftInput[i] + rightInput[i], res.getInt(i));
    }
  }

  @Test
  public void testAdditionWithConstantPreservesEncodedSegments() {
    Column encodedInput =
        new SegmentedColumn(
            TSDataType.INT32,
            new RunLengthEncodedColumn(new IntColumn(1, Optional.empty(), new int[] {3}), 2),
            DictionaryColumn.create(
                3, new IntColumn(2, Optional.empty(), new int[] {1, 4}), new int[] {0, 1, 0}));
    Column constant =
        new RunLengthEncodedColumn(
            new IntColumn(1, Optional.empty(), new int[] {10}), encodedInput.getPositionCount());
    TsBlock encodedBlock =
        new TsBlock(new TimeColumn(5, new long[] {0, 1, 2, 3, 4}), encodedInput, constant);
    IdentityColumnTransformer encodedLeft = new IdentityColumnTransformer(returnType, 0);
    IdentityColumnTransformer encodedRight = new IdentityColumnTransformer(returnType, 1);
    encodedLeft.addReferenceCount();
    encodedRight.addReferenceCount();
    encodedLeft.initFromTsBlock(encodedBlock);
    encodedRight.initFromTsBlock(encodedBlock);

    BinaryColumnTransformer transformer =
        new ArithmeticAdditionColumnTransformer(returnType, encodedLeft, encodedRight);
    transformer.addReferenceCount();
    transformer.evaluate();
    Column result = transformer.getColumn();

    Assert.assertTrue(result instanceof SegmentedColumn);
    SegmentedColumn segmentedResult = (SegmentedColumn) result;
    Assert.assertTrue(segmentedResult.getSegment(0) instanceof RunLengthEncodedColumn);
    Assert.assertTrue(segmentedResult.getSegment(1) instanceof DictionaryColumn);
    Assert.assertArrayEquals(new int[] {13, 13, 11, 14, 11}, result.getInts());
  }

  @Test
  public void testBinaryTransformEvaluatesRepeatedDictionaryPairsOnce() {
    Column left =
        DictionaryColumn.create(
            6, new IntColumn(2, Optional.empty(), new int[] {1, 2}), new int[] {0, 0, 1, 1, 0, 0});
    Column right =
        DictionaryColumn.create(
            6,
            new IntColumn(2, Optional.empty(), new int[] {10, 20}),
            new int[] {0, 0, 1, 1, 0, 0});
    TsBlock encodedBlock =
        new TsBlock(new TimeColumn(6, new long[] {0, 1, 2, 3, 4, 5}), left, right);

    Column result =
        evaluateEncodedArithmetic(
            new ArithmeticAdditionColumnTransformer(
                returnType, encodedIdentity(encodedBlock, 0), encodedIdentity(encodedBlock, 1)));

    Assert.assertTrue(result instanceof DictionaryColumn);
    Assert.assertEquals(2, ((DictionaryColumn) result).getDictionary().getPositionCount());
    int[] expected = new int[] {11, 11, 22, 22, 11, 11};
    for (int i = 0; i < expected.length; i++) {
      Assert.assertEquals(expected[i], result.getInt(i));
    }
  }

  @Test
  public void testAdditionAndSubtractionWithConstantPreserveDelta() {
    byte[] packedResiduals = new byte[1];
    BytesUtils.intToBytes(0, packedResiduals, 0, 2);
    BytesUtils.intToBytes(1, packedResiduals, 2, 2);
    BytesUtils.intToBytes(2, packedResiduals, 4, 2);
    Column delta = DeltaEncodedColumn.createInt(TSDataType.INT32, 100, 4, 2, 3, packedResiduals);
    Column constant =
        new RunLengthEncodedColumn(
            new IntColumn(1, Optional.empty(), new int[] {10}), delta.getPositionCount());
    TsBlock encodedBlock = new TsBlock(new TimeColumn(4, new long[] {0, 1, 2, 3}), delta, constant);

    Column additionResult =
        evaluateEncodedArithmetic(
            new ArithmeticAdditionColumnTransformer(
                returnType, encodedIdentity(encodedBlock, 0), encodedIdentity(encodedBlock, 1)));
    Assert.assertTrue(additionResult instanceof DeltaEncodedColumn);
    Assert.assertArrayEquals(new int[] {110, 114, 119, 125}, additionResult.getInts());

    Column subtractionResult =
        evaluateEncodedArithmetic(
            new ArithmeticSubtractionColumnTransformer(
                returnType, encodedIdentity(encodedBlock, 0), encodedIdentity(encodedBlock, 1)));
    Assert.assertTrue(subtractionResult instanceof DeltaEncodedColumn);
    Assert.assertArrayEquals(new int[] {90, 94, 99, 105}, subtractionResult.getInts());

    Column reverseSubtractionResult =
        evaluateEncodedArithmetic(
            new ArithmeticSubtractionColumnTransformer(
                returnType, encodedIdentity(encodedBlock, 1), encodedIdentity(encodedBlock, 0)));
    Assert.assertTrue(reverseSubtractionResult instanceof DeltaEncodedColumn);
    Assert.assertArrayEquals(new int[] {-90, -94, -99, -105}, reverseSubtractionResult.getInts());
  }

  private static IdentityColumnTransformer encodedIdentity(TsBlock block, int columnIndex) {
    IdentityColumnTransformer identity = new IdentityColumnTransformer(returnType, columnIndex);
    identity.addReferenceCount();
    identity.initFromTsBlock(block);
    return identity;
  }

  private static Column evaluateEncodedArithmetic(BinaryColumnTransformer transformer) {
    transformer.addReferenceCount();
    transformer.evaluate();
    return transformer.getColumn();
  }

  @Test
  public void testSubtraction() {
    BinaryColumnTransformer transformer =
        new ArithmeticSubtractionColumnTransformer(returnType, leftOperand, rightOperand);
    transformer.addReferenceCount();
    transformer.evaluate();
    Column res = transformer.getColumn();
    Assert.assertEquals(POSITION_COUNT, res.getPositionCount());
    for (int i = 0; i < POSITION_COUNT; i++) {
      Assert.assertEquals(leftInput[i] - rightInput[i], res.getInt(i));
    }
  }

  @Test
  public void testMultiplication() {
    BinaryColumnTransformer transformer =
        new ArithmeticMultiplicationColumnTransformer(returnType, leftOperand, rightOperand);
    transformer.addReferenceCount();
    transformer.evaluate();
    Column res = transformer.getColumn();
    Assert.assertEquals(POSITION_COUNT, res.getPositionCount());
    for (int i = 0; i < POSITION_COUNT; i++) {
      Assert.assertEquals(leftInput[i] * rightInput[i], res.getInt(i));
    }
  }

  @Test
  public void testDivision() {
    BinaryColumnTransformer transformer =
        new ArithmeticDivisionColumnTransformer(returnType, leftOperand, rightOperand);
    transformer.addReferenceCount();
    transformer.evaluate();
    Column res = transformer.getColumn();
    Assert.assertEquals(POSITION_COUNT, res.getPositionCount());
    for (int i = 0; i < POSITION_COUNT; i++) {
      Assert.assertEquals(leftInput[i] / rightInput[i], res.getInt(i));
    }
  }

  @Test
  public void testModulo() {
    BinaryColumnTransformer transformer =
        new ArithmeticModuloColumnTransformer(returnType, leftOperand, rightOperand);
    transformer.addReferenceCount();
    transformer.evaluate();
    Column res = transformer.getColumn();
    Assert.assertEquals(POSITION_COUNT, res.getPositionCount());
    for (int i = 0; i < POSITION_COUNT; i++) {
      Assert.assertEquals(leftInput[i] % rightInput[i], res.getInt(i));
    }
  }

  @Test
  public void testEqualTo() {
    BinaryColumnTransformer transformer =
        new CompareEqualToColumnTransformer(booleanType, leftOperand, rightOperand);
    transformer.addReferenceCount();
    transformer.evaluate();
    Column res = transformer.getColumn();
    Assert.assertEquals(POSITION_COUNT, res.getPositionCount());
    for (int i = 0; i < POSITION_COUNT; i++) {
      Assert.assertEquals(leftInput[i] == rightInput[i], res.getBoolean(i));
    }
  }

  @Test
  public void testGreaterEqual() {
    BinaryColumnTransformer transformer =
        new CompareGreaterEqualColumnTransformer(booleanType, leftOperand, rightOperand);
    transformer.addReferenceCount();
    transformer.evaluate();
    Column res = transformer.getColumn();
    Assert.assertEquals(POSITION_COUNT, res.getPositionCount());
    for (int i = 0; i < POSITION_COUNT; i++) {
      Assert.assertEquals(leftInput[i] >= rightInput[i], res.getBoolean(i));
    }
  }

  @Test
  public void testGreaterThan() {
    BinaryColumnTransformer transformer =
        new CompareGreaterThanColumnTransformer(booleanType, leftOperand, rightOperand);
    transformer.addReferenceCount();
    transformer.evaluate();
    Column res = transformer.getColumn();
    Assert.assertEquals(POSITION_COUNT, res.getPositionCount());
    for (int i = 0; i < POSITION_COUNT; i++) {
      Assert.assertEquals(leftInput[i] > rightInput[i], res.getBoolean(i));
    }
  }

  @Test
  public void testLessEqual() {
    BinaryColumnTransformer transformer =
        new CompareLessEqualColumnTransformer(booleanType, leftOperand, rightOperand);
    transformer.addReferenceCount();
    transformer.evaluate();
    Column res = transformer.getColumn();
    Assert.assertEquals(POSITION_COUNT, res.getPositionCount());
    for (int i = 0; i < POSITION_COUNT; i++) {
      Assert.assertEquals(leftInput[i] <= rightInput[i], res.getBoolean(i));
    }
  }

  @Test
  public void testLessThan() {
    BinaryColumnTransformer transformer =
        new CompareGreaterThanColumnTransformer(booleanType, leftOperand, rightOperand);
    transformer.addReferenceCount();
    transformer.evaluate();
    Column res = transformer.getColumn();
    Assert.assertEquals(POSITION_COUNT, res.getPositionCount());
    for (int i = 0; i < POSITION_COUNT; i++) {
      Assert.assertEquals(leftInput[i] < rightInput[i], res.getBoolean(i));
    }
  }

  @Test
  public void testNonEqual() {
    BinaryColumnTransformer transformer =
        new CompareNonEqualColumnTransformer(booleanType, leftOperand, rightOperand);
    transformer.addReferenceCount();
    transformer.evaluate();
    Column res = transformer.getColumn();
    Assert.assertEquals(POSITION_COUNT, res.getPositionCount());
    for (int i = 0; i < POSITION_COUNT; i++) {
      Assert.assertEquals(leftInput[i] != rightInput[i], res.getBoolean(i));
    }
  }
}
