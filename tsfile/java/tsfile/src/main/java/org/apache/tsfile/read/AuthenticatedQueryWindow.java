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

import java.util.Arrays;
import java.util.function.IntPredicate;

/** Query-scoped OFFSET/LIMIT state shared across authenticated chunks and pages. */
final class AuthenticatedQueryWindow {

  private long remainingOffset;
  private long remainingLimit;
  private long preAppliedOffset;

  AuthenticatedQueryWindow(long offset, long limit) {
    if (offset < 0 || limit < 0) {
      throw new IllegalArgumentException();
    }
    remainingOffset = offset;
    remainingLimit = limit;
  }

  long getRemainingOffset() {
    return remainingOffset;
  }

  long getRemainingLimit() {
    return remainingLimit;
  }

  long getPreAppliedOffset() {
    return preAppliedOffset;
  }

  boolean isDone() {
    return remainingLimit == 0;
  }

  void skipBeforeRead(long rows) {
    if (rows < 0 || rows > remainingOffset) {
      throw new IllegalArgumentException();
    }
    remainingOffset -= rows;
    preAppliedOffset = Math.addExact(preAppliedOffset, rows);
  }

  void publish(long rows) {
    if (rows < 0 || rows > remainingLimit) {
      throw new IllegalArgumentException();
    }
    remainingLimit -= rows;
  }

  /**
   * Applies the remaining window to one already authenticated page without retaining skipped
   * plaintext rows. Returned positions are always in physical ascending order; scan order only
   * controls which end of the page consumes OFFSET/LIMIT first.
   */
  WindowSelection selectPositions(int positionCount, boolean ascending, IntPredicate publishable) {
    if (positionCount < 0 || publishable == null) {
      throw new IllegalArgumentException();
    }
    int capacity = Math.toIntExact(Math.min(Integer.toUnsignedLong(positionCount), remainingLimit));
    int[] selected = new int[capacity];
    int selectedCount = 0;
    int position = ascending ? 0 : positionCount - 1;
    while (position >= 0 && position < positionCount && remainingLimit > 0) {
      if (publishable.test(position)) {
        if (remainingOffset > 0) {
          remainingOffset--;
          preAppliedOffset++;
        } else {
          selected[selectedCount++] = position;
          remainingLimit--;
        }
      }
      position += ascending ? 1 : -1;
    }
    if (!ascending) {
      for (int left = 0, right = selectedCount - 1; left < right; left++, right--) {
        int swap = selected[left];
        selected[left] = selected[right];
        selected[right] = swap;
      }
    }
    boolean identity = selectedCount == positionCount;
    return new WindowSelection(identity ? null : Arrays.copyOf(selected, selectedCount), identity);
  }

  static final class WindowSelection {
    private final int[] positions;
    private final boolean identity;

    private WindowSelection(int[] positions, boolean identity) {
      this.positions = positions;
      this.identity = identity;
    }

    int[] getPositions() {
      return positions;
    }

    boolean isIdentity() {
      return identity;
    }
  }
}
