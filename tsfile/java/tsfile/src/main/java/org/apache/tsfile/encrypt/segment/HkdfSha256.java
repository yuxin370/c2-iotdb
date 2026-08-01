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

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import java.security.GeneralSecurityException;
import java.util.Arrays;

/** Minimal RFC 5869 HKDF-SHA256 implementation with bounded output. */
public final class HkdfSha256 {

  private static final String ALGORITHM = "HmacSHA256";
  private static final int HASH_LENGTH = 32;

  private HkdfSha256() {}

  public static byte[] extract(byte[] salt, byte[] inputKeyMaterial) {
    if (inputKeyMaterial == null) {
      throw new SecureFormatException(SecureFormatError.KEY_UNAVAILABLE);
    }
    byte[] effectiveSalt =
        salt == null || salt.length == 0 ? new byte[HASH_LENGTH] : Arrays.copyOf(salt, salt.length);
    try {
      Mac mac = Mac.getInstance(ALGORITHM);
      mac.init(new SecretKeySpec(effectiveSalt, ALGORITHM));
      return mac.doFinal(inputKeyMaterial);
    } catch (GeneralSecurityException e) {
      throw new SecureFormatException(SecureFormatError.KEY_UNAVAILABLE, e);
    } finally {
      Arrays.fill(effectiveSalt, (byte) 0);
    }
  }

  public static byte[] expand(byte[] pseudoRandomKey, byte[] info, int outputLength) {
    if (pseudoRandomKey == null || pseudoRandomKey.length < HASH_LENGTH) {
      throw new SecureFormatException(SecureFormatError.KEY_UNAVAILABLE);
    }
    if (outputLength <= 0 || outputLength > 255 * HASH_LENGTH) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    byte[] effectiveInfo = info == null ? new byte[0] : info;
    byte[] output = new byte[outputLength];
    byte[] previous = new byte[0];
    int offset = 0;
    try {
      Mac mac = Mac.getInstance(ALGORITHM);
      mac.init(new SecretKeySpec(pseudoRandomKey, ALGORITHM));
      for (int block = 1; offset < outputLength; block++) {
        mac.reset();
        mac.update(previous);
        mac.update(effectiveInfo);
        mac.update((byte) block);
        byte[] next = mac.doFinal();
        Arrays.fill(previous, (byte) 0);
        previous = next;
        int copied = Math.min(previous.length, outputLength - offset);
        System.arraycopy(previous, 0, output, offset, copied);
        offset += copied;
      }
      return output;
    } catch (GeneralSecurityException e) {
      Arrays.fill(output, (byte) 0);
      throw new SecureFormatException(SecureFormatError.KEY_UNAVAILABLE, e);
    } finally {
      Arrays.fill(previous, (byte) 0);
    }
  }
}
