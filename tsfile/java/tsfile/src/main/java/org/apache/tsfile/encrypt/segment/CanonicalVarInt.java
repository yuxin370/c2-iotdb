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

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;

/** Minimal ULEB128 and ZigZag encoding used by authenticated directories. */
final class CanonicalVarInt {

  private CanonicalVarInt() {}

  static void writeUnsigned(ByteArrayOutputStream output, long value) {
    long remaining = value;
    do {
      int next = (int) (remaining & 0x7F);
      remaining >>>= 7;
      output.write(remaining == 0 ? next : next | 0x80);
    } while (remaining != 0);
  }

  static long readUnsigned(ByteBuffer input) {
    long result = 0;
    int count = 0;
    int lastPayload;
    do {
      if (!input.hasRemaining() || count == 10) {
        throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
      }
      int next = Byte.toUnsignedInt(input.get());
      lastPayload = next & 0x7F;
      if (count == 9 && lastPayload > 1) {
        throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
      }
      result |= (long) lastPayload << (count * 7);
      count++;
      if ((next & 0x80) == 0) {
        if (count > 1 && lastPayload == 0) {
          throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
        }
        return result;
      }
    } while (true);
  }

  static void writeSigned(ByteArrayOutputStream output, long value) {
    writeUnsigned(output, (value << 1) ^ (value >> 63));
  }

  static long readSigned(ByteBuffer input) {
    long encoded = readUnsigned(input);
    return (encoded >>> 1) ^ -(encoded & 1);
  }

  static int checkedInt(long value) {
    if (value < 0 || value > Integer.MAX_VALUE) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    return (int) value;
  }
}
