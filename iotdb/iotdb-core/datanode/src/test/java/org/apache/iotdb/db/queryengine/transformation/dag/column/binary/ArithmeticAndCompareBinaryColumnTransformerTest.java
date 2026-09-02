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

import org.apache.iotdb.calc.execution.aggregation.Accumulator;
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
import org.apache.iotdb.common.rpc.thrift.TAggregationType;
import org.apache.iotdb.db.queryengine.execution.aggregation.AccumulatorFactory;

import org.apache.tsfile.block.column.Column;
import org.apache.tsfile.block.column.ColumnBuilder;
import org.apache.tsfile.encoding.decoder.DeltaBinaryDecoder;
import org.apache.tsfile.encoding.decoder.IntRleDecoder;
import org.apache.tsfile.encoding.encoder.DeltaBinaryEncoder;
import org.apache.tsfile.encoding.encoder.IntRleEncoder;
import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.file.header.PageHeader;
import org.apache.tsfile.read.common.block.TsBlock;
import org.apache.tsfile.read.common.block.TsBlockBuilder;
import org.apache.tsfile.read.common.block.column.DeltaEncodedColumn;
import org.apache.tsfile.read.common.block.column.DictionaryColumn;
import org.apache.tsfile.read.common.block.column.DoubleColumnBuilder;
import org.apache.tsfile.read.common.block.column.IntColumn;
import org.apache.tsfile.read.common.block.column.RunLengthEncodedColumn;
import org.apache.tsfile.read.common.block.column.SegmentedColumn;
import org.apache.tsfile.read.common.block.column.TimeColumn;
import org.apache.tsfile.read.common.block.column.TimeColumnBuilder;
import org.apache.tsfile.read.common.type.Type;
import org.apache.tsfile.read.common.type.TypeFactory;
import org.apache.tsfile.read.reader.IPageReader;
import org.apache.tsfile.read.reader.page.PageReader;
import org.apache.tsfile.utils.BytesUtils;
import org.apache.tsfile.write.page.PageWriter;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.Collections;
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
    int[] dictionaryIds = new int[] {0, 1, 0};
    Column dictionaryInput =
        DictionaryColumn.create(
            3, new IntColumn(2, Optional.empty(), new int[] {1, 4}), dictionaryIds);
    Column encodedInput =
        new SegmentedColumn(
            TSDataType.INT32,
            new RunLengthEncodedColumn(new IntColumn(1, Optional.empty(), new int[] {3}), 2),
            dictionaryInput);
    Column constant =
        new RunLengthEncodedColumn(
            new IntColumn(1, Optional.empty(), new int[] {1}), encodedInput.getPositionCount());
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
    Assert.assertEquals(2, segmentedResult.getSegmentCount());
    Assert.assertTrue(segmentedResult.getSegment(0) instanceof RunLengthEncodedColumn);
    Assert.assertTrue(segmentedResult.getSegment(1) instanceof DictionaryColumn);
    Assert.assertEquals(
        1, ((RunLengthEncodedColumn) segmentedResult.getSegment(0)).getValue().getPositionCount());
    Assert.assertSame(
        dictionaryIds, ((DictionaryColumn) segmentedResult.getSegment(1)).getRawIds());
    Assert.assertArrayEquals(new int[] {4, 4, 2, 5, 2}, result.getInts());
  }

  @Test
  public void testTwoEncodedColumnsPreservePhysicalSegments() {
    Column left =
        new SegmentedColumn(
            TSDataType.INT32,
            new RunLengthEncodedColumn(new IntColumn(1, Optional.empty(), new int[] {2}), 3),
            DictionaryColumn.create(
                4, new IntColumn(2, Optional.empty(), new int[] {1, 4}), new int[] {0, 1, 0, 1}));
    Column right =
        new SegmentedColumn(
            TSDataType.INT32,
            new RunLengthEncodedColumn(new IntColumn(1, Optional.empty(), new int[] {10}), 3),
            DictionaryColumn.create(
                4, new IntColumn(2, Optional.empty(), new int[] {20, 30}), new int[] {0, 1, 0, 1}));
    TsBlock block = new TsBlock(new TimeColumn(7, new long[] {0, 1, 2, 3, 4, 5, 6}), left, right);

    Column result =
        evaluateEncodedArithmetic(
            new ArithmeticAdditionColumnTransformer(
                returnType, encodedIdentity(block, 0), encodedIdentity(block, 1)));

    Assert.assertTrue(result instanceof SegmentedColumn);
    SegmentedColumn segmentedResult = (SegmentedColumn) result;
    Assert.assertTrue(segmentedResult.getSegment(0) instanceof RunLengthEncodedColumn);
    Assert.assertTrue(segmentedResult.getSegment(1) instanceof DictionaryColumn);
    Assert.assertArrayEquals(new int[] {12, 12, 12, 21, 34, 21, 34}, result.getInts());
  }

  @Test
  public void testPageScanTransformAvgAndSumStayEncoded() throws IOException {
    PageWriter writer = new PageWriter();
    writer.setTimeEncoder(new DeltaBinaryEncoder.LongDeltaEncoder());
    writer.setValueEncoder(new IntRleEncoder());
    writer.initStatistics(TSDataType.INT32);
    int positionCount = 96;
    for (int i = 0; i < positionCount; i++) {
      writer.write(i, i < 64 ? 7 : i - 64);
    }
    IPageReader reader =
        new PageReader(
            new PageHeader(0, 0, writer.getStatistics()),
            ByteBuffer.wrap(writer.getUncompressedBytes().array()),
            TSDataType.INT32,
            new IntRleDecoder(),
            new DeltaBinaryDecoder.LongDeltaDecoder());
    TsBlock scanned = reader.getAllSatisfiedData();
    Assert.assertTrue(scanned.getColumn(0) instanceof SegmentedColumn);

    Column constant =
        new RunLengthEncodedColumn(
            new IntColumn(1, Optional.empty(), new int[] {1}), positionCount);
    TsBlock transformInput = new TsBlock(scanned.getTimeColumn(), scanned.getColumn(0), constant);
    Column transformed =
        evaluateEncodedArithmetic(
            new ArithmeticAdditionColumnTransformer(
                returnType,
                encodedIdentity(transformInput, 0),
                encodedIdentity(transformInput, 1)));
    Assert.assertTrue(transformed instanceof SegmentedColumn);
    Assert.assertTrue(
        ((SegmentedColumn) transformed).getSegment(0) instanceof RunLengthEncodedColumn);

    Accumulator avg = createNumericAccumulator(TAggregationType.AVG);
    avg.addInput(new Column[] {scanned.getTimeColumn(), transformed}, null);
    ColumnBuilder avgResult = new DoubleColumnBuilder(null, 1);
    avg.outputFinal(avgResult);
    Assert.assertEquals(1040.0 / positionCount, avgResult.build().getDouble(0), 0.0001);

    Accumulator sum = createNumericAccumulator(TAggregationType.SUM);
    sum.addInput(new Column[] {scanned.getTimeColumn(), transformed}, null);
    ColumnBuilder sumResult = new DoubleColumnBuilder(null, 1);
    sum.outputFinal(sumResult);
    Assert.assertEquals(1040, sumResult.build().getDouble(0), 0.0001);
  }

  private static Accumulator createNumericAccumulator(TAggregationType aggregationType) {
    return AccumulatorFactory.createBuiltinAccumulator(
        aggregationType,
        Collections.singletonList(TSDataType.INT32),
        Collections.emptyList(),
        Collections.emptyMap(),
        true);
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

  @Test
  public void testAdditionPromotedToDoublePreservesDelta() {
    byte[] packedResiduals = new byte[1];
    BytesUtils.intToBytes(0, packedResiduals, 0, 2);
    BytesUtils.intToBytes(1, packedResiduals, 2, 2);
    BytesUtils.intToBytes(2, packedResiduals, 4, 2);
    Column delta = DeltaEncodedColumn.createInt(TSDataType.INT32, 100, 4, 2, 3, packedResiduals);
    Column constant =
        new RunLengthEncodedColumn(
            new IntColumn(1, Optional.empty(), new int[] {7}), delta.getPositionCount());
    TsBlock encodedBlock = new TsBlock(new TimeColumn(4, new long[] {0, 1, 2, 3}), delta, constant);
    Type intType = TypeFactory.getType(TSDataType.INT32);

    IdentityColumnTransformer left = new IdentityColumnTransformer(intType, 0);
    IdentityColumnTransformer right = new IdentityColumnTransformer(intType, 1);
    left.addReferenceCount();
    right.addReferenceCount();
    left.initFromTsBlock(encodedBlock);
    right.initFromTsBlock(encodedBlock);
    Column result =
        evaluateEncodedArithmetic(
            new ArithmeticAdditionColumnTransformer(
                TypeFactory.getType(TSDataType.DOUBLE), left, right));

    Assert.assertTrue(result instanceof DeltaEncodedColumn);
    Assert.assertEquals(TSDataType.DOUBLE, result.getDataType());
    Assert.assertArrayEquals(new double[] {107, 111, 116, 122}, result.getDoubles(), 0);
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
