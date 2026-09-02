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

package org.apache.tsfile.tools;

import java.util.Arrays;

final class AuthenticatedTsFileToolSupport {

  static final String DEFAULT_KEY_ENV = "TSFILE_AUTH_MASTER_KEY_HEX";

  private AuthenticatedTsFileToolSupport() {}

  static byte[] decodeHex(String value) {
    if (value == null
        || value.length() < 32
        || value.length() > 8192
        || (value.length() & 1) != 0) {
      throw new IllegalArgumentException("invalid master key");
    }
    byte[] result = new byte[value.length() / 2];
    for (int i = 0; i < result.length; i++) {
      int high = Character.digit(value.charAt(i * 2), 16);
      int low = Character.digit(value.charAt(i * 2 + 1), 16);
      if (high < 0 || low < 0) {
        Arrays.fill(result, (byte) 0);
        throw new IllegalArgumentException("invalid master key");
      }
      result[i] = (byte) ((high << 4) | low);
    }
    return result;
  }
}
