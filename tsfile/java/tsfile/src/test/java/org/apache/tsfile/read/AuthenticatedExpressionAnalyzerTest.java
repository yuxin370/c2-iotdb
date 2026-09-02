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

package org.apache.tsfile.read;

import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.read.common.Path;
import org.apache.tsfile.read.expression.impl.BinaryExpression;
import org.apache.tsfile.read.expression.impl.GlobalTimeExpression;
import org.apache.tsfile.read.expression.impl.SingleSeriesExpression;
import org.apache.tsfile.read.filter.factory.TimeFilterApi;
import org.apache.tsfile.read.filter.factory.ValueFilterApi;

import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

public class AuthenticatedExpressionAnalyzerTest {

  private static final Path PATH = new Path("root.sg.d", "s", true);

  @Test
  public void separatesCombinedTimeAndValuePredicates() {
    AuthenticatedExpressionAnalyzer.Analysis analysis =
        AuthenticatedExpressionAnalyzer.analyze(
            BinaryExpression.and(
                new GlobalTimeExpression(TimeFilterApi.between(10, 20)),
                new SingleSeriesExpression(PATH, ValueFilterApi.gt(0, 7, TSDataType.INT32))));

    assertTrue(analysis.isSupported());
    assertEquals(PATH, analysis.getValuePath());
    assertNotNull(analysis.getTimeFilter());
    assertNotNull(analysis.getValueFilter());
    assertEquals(1, analysis.getTimeFilter().getTimeRanges().size());
  }

  @Test
  public void keepsConjunctivePredicatesForDifferentColumns() {
    Path secondPath = new Path("root.sg.d", "s2", true);
    AuthenticatedExpressionAnalyzer.Analysis analysis =
        AuthenticatedExpressionAnalyzer.analyze(
            BinaryExpression.and(
                new SingleSeriesExpression(PATH, ValueFilterApi.gt(0, 7, TSDataType.INT32)),
                new SingleSeriesExpression(
                    secondPath, ValueFilterApi.ltEq(0, 11L, TSDataType.INT64))));

    assertTrue(analysis.isSupported());
    assertEquals(2, analysis.getValuePredicates().size());
    assertEquals(PATH, analysis.getValuePredicates().get(0).getPath());
    assertEquals(secondPath, analysis.getValuePredicates().get(1).getPath());
  }

  @Test
  public void rejectsNonSeparableMixedOr() {
    AuthenticatedExpressionAnalyzer.Analysis analysis =
        AuthenticatedExpressionAnalyzer.analyze(
            BinaryExpression.or(
                new GlobalTimeExpression(TimeFilterApi.gtEq(10)),
                new SingleSeriesExpression(PATH, ValueFilterApi.gt(0, 7, TSDataType.INT32))));

    assertTrue(!analysis.isSupported());
  }
}
