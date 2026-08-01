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

import org.apache.tsfile.read.common.TimeRange;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** Immutable public scan-order, pagination and trusted deletion options for a TsFile query. */
public final class TsFileQueryOptions {

  public enum ScanOrder {
    ASCENDING,
    DESCENDING
  }

  private final ScanOrder scanOrder;
  private final long offset;
  private final long limit;
  private final List<TimeRange> deletionIntervals;

  private TsFileQueryOptions(Builder builder) {
    scanOrder = builder.scanOrder;
    offset = builder.offset;
    limit = builder.limit;
    deletionIntervals = Collections.unmodifiableList(new ArrayList<>(builder.deletionIntervals));
  }

  public static Builder builder() {
    return new Builder();
  }

  public ScanOrder getScanOrder() {
    return scanOrder;
  }

  public long getOffset() {
    return offset;
  }

  public long getLimit() {
    return limit;
  }

  /**
   * Returns trusted deletion intervals loaded by the caller from its persisted modification
   * metadata. The reader applies them before ordering and pagination.
   */
  public List<TimeRange> getDeletionIntervals() {
    return deletionIntervals;
  }

  public static final class Builder {
    private ScanOrder scanOrder = ScanOrder.ASCENDING;
    private long offset;
    private long limit = Long.MAX_VALUE;
    private List<TimeRange> deletionIntervals = Collections.emptyList();

    private Builder() {}

    public Builder scanOrder(ScanOrder value) {
      if (value == null) {
        throw new IllegalArgumentException();
      }
      scanOrder = value;
      return this;
    }

    public Builder offset(long value) {
      if (value < 0) {
        throw new IllegalArgumentException();
      }
      offset = value;
      return this;
    }

    public Builder limit(long value) {
      if (value < 0) {
        throw new IllegalArgumentException();
      }
      limit = value;
      return this;
    }

    public Builder deletionIntervals(List<TimeRange> value) {
      if (value == null) {
        throw new IllegalArgumentException();
      }
      List<TimeRange> copy = new ArrayList<>(value.size());
      for (TimeRange interval : value) {
        if (interval == null) {
          throw new IllegalArgumentException();
        }
        copy.add(new TimeRange(interval.getMin(), interval.getMax()));
      }
      deletionIntervals = TimeRange.sortAndMerge(copy);
      return this;
    }

    public TsFileQueryOptions build() {
      return new TsFileQueryOptions(this);
    }
  }
}
