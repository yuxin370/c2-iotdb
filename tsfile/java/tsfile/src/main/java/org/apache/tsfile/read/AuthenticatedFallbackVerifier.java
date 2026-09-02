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
import org.apache.tsfile.file.metadata.IDeviceID;
import org.apache.tsfile.read.common.Path;
import org.apache.tsfile.read.common.TimeRange;
import org.apache.tsfile.read.expression.QueryExpression;

import java.io.IOException;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Authenticates only chunks that the legacy executor can reach for one fallback query. */
final class AuthenticatedFallbackVerifier {

  private final TsFileSequenceReader reader;

  AuthenticatedFallbackVerifier(TsFileSequenceReader reader) {
    this.reader = reader;
  }

  long verify(QueryExpression queryExpression) throws IOException {
    return verify(queryExpression, Long.MIN_VALUE, Long.MAX_VALUE);
  }

  long verify(QueryExpression queryExpression, long partitionStart, long partitionEnd)
      throws IOException {
    if (queryExpression == null
        || queryExpression.getSelectedSeries() == null
        || partitionStart > partitionEnd) {
      throw new IllegalArgumentException();
    }

    AuthenticatedExpressionAnalyzer.Analysis expression =
        AuthenticatedExpressionAnalyzer.analyze(queryExpression.getExpression());
    List<TimeRange> timeRanges =
        expression.isSupported() && expression.getTimeFilter() != null
            ? expression.getTimeFilter().getTimeRanges()
            : Collections.emptyList();

    Map<IDeviceID, Set<String>> measurementsByDevice = new HashMap<>();
    for (Path path : queryExpression.getSelectedSeries()) {
      addPath(measurementsByDevice, path);
    }
    AuthenticatedExpressionAnalyzer.collectValuePaths(
        queryExpression.getExpression(), path -> addPath(measurementsByDevice, path));

    Set<Long> verifiedOffsets = new HashSet<>();
    for (Map.Entry<IDeviceID, Set<String>> deviceEntry : measurementsByDevice.entrySet()) {
      Map<String, List<ChunkMetadata>> chunks =
          reader.readChunkMetadataInDevice(deviceEntry.getKey());
      List<ChunkMetadata> timeChunks = chunks.get("");
      if (timeChunks != null) {
        verifyCandidates(timeChunks, timeRanges, partitionStart, partitionEnd, verifiedOffsets);
      }
      for (String measurement : deviceEntry.getValue()) {
        List<ChunkMetadata> valueChunks = chunks.get(measurement);
        if (valueChunks != null) {
          verifyCandidates(valueChunks, timeRanges, partitionStart, partitionEnd, verifiedOffsets);
        }
      }
    }
    return verifiedOffsets.size();
  }

  private void verifyCandidates(
      List<ChunkMetadata> chunks,
      List<TimeRange> timeRanges,
      long partitionStart,
      long partitionEnd,
      Set<Long> verifiedOffsets)
      throws IOException {
    for (ChunkMetadata chunk : chunks) {
      long offset = chunk.getOffsetOfChunkHeader();
      if (offset < partitionStart
          || offset >= partitionEnd
          || !matchesTime(chunk, timeRanges)
          || !verifiedOffsets.add(offset)) {
        continue;
      }
      reader.readMemChunk(chunk);
    }
  }

  private static boolean matchesTime(ChunkMetadata chunk, List<TimeRange> timeRanges) {
    if (timeRanges.isEmpty() || chunk.getStatistics() == null) {
      return true;
    }
    if (chunk.getStatistics().getCount() == 0) {
      return false;
    }
    long start = chunk.getStatistics().getStartTime();
    long end = chunk.getStatistics().getEndTime();
    for (TimeRange range : timeRanges) {
      if (start <= range.getMax() && range.getMin() <= end) {
        return true;
      }
    }
    return false;
  }

  private static void addPath(Map<IDeviceID, Set<String>> paths, Path path) {
    if (path != null && path.getIDeviceID() != null && path.getMeasurement() != null) {
      paths
          .computeIfAbsent(path.getIDeviceID(), ignored -> new HashSet<>())
          .add(path.getMeasurement());
    }
  }
}
