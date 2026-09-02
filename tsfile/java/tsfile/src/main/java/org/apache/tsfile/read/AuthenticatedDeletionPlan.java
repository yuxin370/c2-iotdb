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

import org.apache.tsfile.file.metadata.ChunkMetadata;
import org.apache.tsfile.read.common.TimeRange;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;

/** Immutable, normalized deletion intervals for one authenticated chunk execution. */
final class AuthenticatedDeletionPlan {

  private final List<TimeRange> rowIntervals;
  private final List<List<TimeRange>> valueIntervals;

  private AuthenticatedDeletionPlan(
      List<TimeRange> rowIntervals, List<List<TimeRange>> valueIntervals) {
    this.rowIntervals = rowIntervals;
    this.valueIntervals = valueIntervals;
  }

  static AuthenticatedDeletionPlan aligned(
      ChunkMetadata timeChunk, List<ChunkMetadata> valueChunks, List<TimeRange> queryIntervals) {
    List<TimeRange> rows = merge(queryIntervals, deletionIntervals(timeChunk));
    List<List<TimeRange>> values = new ArrayList<>(valueChunks.size());
    for (ChunkMetadata valueChunk : valueChunks) {
      values.add(normalize(deletionIntervals(valueChunk)));
    }
    return new AuthenticatedDeletionPlan(
        rows, Collections.unmodifiableList(new ArrayList<>(values)));
  }

  static AuthenticatedDeletionPlan nonAligned(ChunkMetadata chunk, List<TimeRange> queryIntervals) {
    return new AuthenticatedDeletionPlan(
        merge(queryIntervals, deletionIntervals(chunk)), Collections.emptyList());
  }

  List<TimeRange> getRowIntervals() {
    return rowIntervals;
  }

  List<List<TimeRange>> getValueIntervals() {
    return valueIntervals;
  }

  private static List<TimeRange> deletionIntervals(ChunkMetadata chunk) {
    List<TimeRange> intervals = chunk == null ? null : chunk.getDeleteIntervalList();
    return intervals == null ? Collections.emptyList() : intervals;
  }

  private static List<TimeRange> merge(List<TimeRange> first, List<TimeRange> second) {
    List<TimeRange> combined = new ArrayList<>();
    if (first != null) {
      combined.addAll(first);
    }
    if (second != null) {
      combined.addAll(second);
    }
    return normalize(combined);
  }

  private static List<TimeRange> normalize(List<TimeRange> source) {
    if (source == null || source.isEmpty()) {
      return Collections.emptyList();
    }
    List<TimeRange> sorted = new ArrayList<>(source.size());
    for (TimeRange interval : source) {
      if (interval == null) {
        throw new IllegalArgumentException();
      }
      sorted.add(new TimeRange(interval.getMin(), interval.getMax()));
    }
    sorted.sort(Comparator.comparingLong(TimeRange::getMin).thenComparingLong(TimeRange::getMax));
    List<TimeRange> merged = new ArrayList<>(sorted.size());
    long start = sorted.get(0).getMin();
    long end = sorted.get(0).getMax();
    for (int index = 1; index < sorted.size(); index++) {
      TimeRange next = sorted.get(index);
      boolean adjacent = end != Long.MAX_VALUE && next.getMin() == end + 1;
      if (next.getMin() <= end || adjacent) {
        end = Math.max(end, next.getMax());
      } else {
        merged.add(new TimeRange(start, end));
        start = next.getMin();
        end = next.getMax();
      }
    }
    merged.add(new TimeRange(start, end));
    return Collections.unmodifiableList(merged);
  }
}
