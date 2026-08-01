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

/** Authenticated-directory confidentiality policy. */
public enum LeakageMode {
  STRICT(0),
  PERFORMANCE(1);

  private final byte id;

  LeakageMode(int id) {
    this.id = (byte) id;
  }

  public byte getId() {
    return id;
  }

  public static LeakageMode fromId(byte id) {
    for (LeakageMode mode : values()) {
      if (mode.id == id) {
        return mode;
      }
    }
    throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
  }
}
