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

import org.apache.tsfile.encrypt.segment.SegmentDescriptor;
import org.apache.tsfile.encrypt.segment.SegmentDirectory;
import org.apache.tsfile.encrypt.segment.SegmentKind;

import org.junit.Test;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class AuthenticatedSegmentCostModelTest {

  @Test
  public void testAdaptiveTargetBounds() {
    AuthenticatedSegmentCostModel model = AuthenticatedSegmentCostModel.defaults();
    assertEquals(4 * 1024, model.policyForPage(1024).getTargetSegmentBytes());
    assertEquals(8 * 1024, model.policyForPage(64 * 1024).getTargetSegmentBytes());
    assertEquals(64 * 1024, model.policyForPage(1024 * 1024).getTargetSegmentBytes());
    assertEquals(128, model.policyForPage(64 * 1024, 128).getTargetLogicalPositions());
    assertEquals(8 * 1024, model.policyForPage(64 * 1024, 128).getTargetSegmentBytes());
  }

  @Test
  public void testSelectiveLayoutAndFragmentationFallback() {
    AuthenticatedSegmentCostModel model = AuthenticatedSegmentCostModel.defaults();
    assertTrue(model.useSegmentedLayout(analysis(4, 16 * 1024)));
    assertFalse(model.useSegmentedLayout(analysis(64, 16)));
  }

  @Test
  public void testSingleDataSegmentUsesWholePage() {
    assertFalse(AuthenticatedSegmentCostModel.defaults().useSegmentedLayout(analysis(1, 128)));
  }

  @Test
  public void testOuterCompressedWholePageCost() {
    assertFalse(
        AuthenticatedSegmentCostModel.defaults()
            .useSegmentedLayout(analysis(4, 16 * 1024), 1, 2, 0, 0, 128));
  }

  @Test
  public void testStorageEstimateChargesRealSegmentMetadata() {
    AuthenticatedSegmentCostModel model = AuthenticatedSegmentCostModel.defaults();
    EncodingAnalysis one = analysis(1, 4096);
    EncodingAnalysis four = analysis(4, 1024);

    long whole = model.estimatedWholePageStorageBytes(one, 1, 2, 0, 0);
    long oneSegment = model.estimatedSegmentedStorageBytes(one, 1, 2, 0, 0);
    long fourSegments = model.estimatedSegmentedStorageBytes(four, 1, 2, 0, 0);
    assertEquals(whole, oneSegment);
    assertTrue(
        fourSegments
            > oneSegment
                + 3L
                    * (SegmentDescriptor.GCM_TAG_SIZE
                        + SegmentDirectory.Entry.COMPACT_CIPHERTEXT_COMMITMENT_SIZE));
  }

  private static EncodingAnalysis analysis(int segmentCount, int segmentBytes) {
    byte[] encoded = new byte[Math.multiplyExact(segmentCount, segmentBytes)];
    List<PlaintextSegmentSpec> segments = new ArrayList<>();
    for (int index = 0; index < segmentCount; index++) {
      ByteBuffer bytes = ByteBuffer.wrap(encoded, index * segmentBytes, segmentBytes).slice();
      segments.add(
          new PlaintextSegmentSpec(
              SegmentKind.TS2DIFF_PACKS, bytes, index, 1, false, 0, 0, 0, 0, null));
    }
    return new EncodingAnalysis(
        ByteBuffer.wrap(encoded), segments, Collections.emptyList(), segmentCount, false, 0, 0);
  }
}
