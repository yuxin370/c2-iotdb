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

/** Stable CCDB-AS-1.0 segment-kind identifiers. */
public enum SegmentKind {
  WHOLE_PAGE(1),
  ENCODING_PREFIX(2),
  ALIGNED_BITMAP(3),
  RLE_RUNS(4),
  DICT_VALUES(5),
  DICT_IDS(6),
  TS2DIFF_PACKS(7),
  AUTHENTICATED_STATISTICS(8),
  PLAIN_VALUES(9);

  private final byte id;

  SegmentKind(int id) {
    this.id = (byte) id;
  }

  public byte getId() {
    return id;
  }

  public boolean isData() {
    return this == WHOLE_PAGE
        || this == RLE_RUNS
        || this == DICT_IDS
        || this == TS2DIFF_PACKS
        || this == PLAIN_VALUES;
  }

  public static SegmentKind fromId(byte id) {
    for (SegmentKind kind : values()) {
      if (kind.id == id) {
        return kind;
      }
    }
    throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
  }
}
