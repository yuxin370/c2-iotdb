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

import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/** SHA-256 commitments over exact stored bytes. */
public final class SegmentHashes {

  private SegmentHashes() {}

  public static byte[] sha256(ByteBuffer input) {
    try {
      MessageDigest digest = MessageDigest.getInstance("SHA-256");
      digest.update(input.duplicate());
      return digest.digest();
    } catch (NoSuchAlgorithmException e) {
      throw new SecureFormatException(SecureFormatError.KEY_UNAVAILABLE, e);
    }
  }

  /** Constant-time comparison of a stored full or truncated commitment with a SHA-256 value. */
  public static boolean matches(byte[] expected, byte[] actual) {
    if (expected == null || actual == null || expected.length > actual.length) {
      return false;
    }
    int difference = 0;
    for (int index = 0; index < expected.length; index++) {
      difference |= expected[index] ^ actual[index];
    }
    return difference == 0;
  }
}
