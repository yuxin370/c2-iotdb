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

package org.apache.tsfile.encrypt.segment;

import org.junit.Test;

import java.util.Random;

/** Deterministic seed/mutation regression for the external coverage-guided fuzz entry point. */
public class AuthenticatedFormatFuzzTest {

  @Test
  public void testValidSeedsAndDeterministicMutationsFailBoundedly() {
    for (int parser = 0; parser < 6; parser++) {
      AuthenticatedFormatFuzzTarget.fuzzerTestOneInput(new byte[] {(byte) parser});
      AuthenticatedFormatFuzzTarget.fuzzerTestOneInput(new byte[] {(byte) (parser | 0x80)});
    }

    Random random = new Random(0x4343444246555A5AL);
    for (int iteration = 0; iteration < 10_000; iteration++) {
      byte[] input = new byte[1 + random.nextInt(256)];
      random.nextBytes(input);
      AuthenticatedFormatFuzzTarget.fuzzerTestOneInput(input);
    }
  }

  @Test
  public void testOversizedInputIsRejectedBeforeParserAllocation() {
    AuthenticatedFormatFuzzTarget.fuzzerTestOneInput(new byte[1024 * 1024 + 1]);
  }
}
