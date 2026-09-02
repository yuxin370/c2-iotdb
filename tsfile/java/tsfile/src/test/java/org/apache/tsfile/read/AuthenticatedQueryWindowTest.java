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

import org.junit.Test;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

public class AuthenticatedQueryWindowTest {

  @Test
  public void testAscendingSelectionDropsOffsetAndNonPublishableRows() {
    AuthenticatedQueryWindow window = new AuthenticatedQueryWindow(2, 3);

    AuthenticatedQueryWindow.WindowSelection selection =
        window.selectPositions(8, true, position -> position != 1 && position != 5);

    assertArrayEquals(new int[] {3, 4, 6}, selection.getPositions());
    assertEquals(2, window.getPreAppliedOffset());
    assertEquals(0, window.getRemainingOffset());
    assertTrue(window.isDone());
  }

  @Test
  public void testDescendingSelectionReturnsPhysicalAscendingPositions() {
    AuthenticatedQueryWindow window = new AuthenticatedQueryWindow(1, 2);

    AuthenticatedQueryWindow.WindowSelection selection =
        window.selectPositions(6, false, position -> true);

    assertArrayEquals(new int[] {3, 4}, selection.getPositions());
    assertEquals(1, window.getPreAppliedOffset());
    assertTrue(window.isDone());
  }

  @Test
  public void testWholePageSkipAndIdentitySelection() {
    AuthenticatedQueryWindow window = new AuthenticatedQueryWindow(4, 5);
    window.skipBeforeRead(4);

    AuthenticatedQueryWindow.WindowSelection selection =
        window.selectPositions(3, true, position -> true);

    assertTrue(selection.isIdentity());
    assertEquals(4, window.getPreAppliedOffset());
    assertEquals(2, window.getRemainingLimit());
  }
}
