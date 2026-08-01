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

import java.util.Collections;
import java.util.EnumMap;
import java.util.Map;
import java.util.concurrent.atomic.LongAdder;

/** Thread-safe collector intended for tests, inspect output and metric bridges. */
public final class InMemorySecureTelemetry implements SecureTelemetry {

  private final EnumMap<Event, LongAdder> objects = new EnumMap<>(Event.class);
  private final EnumMap<Event, LongAdder> bytes = new EnumMap<>(Event.class);

  public InMemorySecureTelemetry() {
    for (Event event : Event.values()) {
      objects.put(event, new LongAdder());
      bytes.put(event, new LongAdder());
    }
  }

  @Override
  public void record(Event event, long objectCount, long byteCount) {
    if (event == null || objectCount < 0 || byteCount < 0) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    objects.get(event).add(objectCount);
    bytes.get(event).add(byteCount);
  }

  public Snapshot snapshot() {
    EnumMap<Event, Long> objectSnapshot = new EnumMap<>(Event.class);
    EnumMap<Event, Long> byteSnapshot = new EnumMap<>(Event.class);
    for (Event event : Event.values()) {
      objectSnapshot.put(event, objects.get(event).sum());
      byteSnapshot.put(event, bytes.get(event).sum());
    }
    return new Snapshot(objectSnapshot, byteSnapshot);
  }

  /** Immutable aggregate view; it deliberately contains no labels or free-form attributes. */
  public static final class Snapshot {
    private final Map<Event, Long> objects;
    private final Map<Event, Long> bytes;

    private Snapshot(Map<Event, Long> objects, Map<Event, Long> bytes) {
      this.objects = Collections.unmodifiableMap(objects);
      this.bytes = Collections.unmodifiableMap(bytes);
    }

    public long getObjectCount(Event event) {
      return objects.get(event);
    }

    public long getByteCount(Event event) {
      return bytes.get(event);
    }

    public Map<Event, Long> getObjectCounts() {
      return objects;
    }

    public Map<Event, Long> getByteCounts() {
      return bytes;
    }
  }
}
