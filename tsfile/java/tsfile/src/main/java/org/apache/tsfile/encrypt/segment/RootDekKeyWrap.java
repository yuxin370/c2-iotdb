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

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;

/** Local AES-GCM root-DEK provider used by the integrated v5 reader/writer API. */
public final class RootDekKeyWrap {

  private static final byte[] KEY_LABEL =
      "CCDB-AS-1.0/local-wrap-key".getBytes(StandardCharsets.US_ASCII);
  private static final byte[] NONCE_LABEL =
      "CCDB-AS-1.0/local-wrap-nonce".getBytes(StandardCharsets.US_ASCII);
  private static final String TRANSFORMATION = "AES/GCM/NoPadding";
  private static final String HMAC = "HmacSHA256";
  private static final int ROOT_DEK_SIZE = 32;
  private static final int TAG_BITS = 128;

  private RootDekKeyWrap() {}

  public static byte[] wrap(byte[] rootDek, byte[] masterKey, byte[] keyId, byte[] wrapContext) {
    if (rootDek == null || rootDek.length != ROOT_DEK_SIZE) {
      throw new SecureFormatException(SecureFormatError.KEY_UNAVAILABLE);
    }
    return crypt(Cipher.ENCRYPT_MODE, rootDek, masterKey, keyId, wrapContext);
  }

  public static byte[] unwrap(
      byte[] wrappedRootDek, byte[] masterKey, byte[] keyId, byte[] wrapContext) {
    byte[] result = crypt(Cipher.DECRYPT_MODE, wrappedRootDek, masterKey, keyId, wrapContext);
    if (result.length != ROOT_DEK_SIZE) {
      Arrays.fill(result, (byte) 0);
      throw new SecureFormatException(SecureFormatError.AUTHENTICATION_FAILED);
    }
    return result;
  }

  private static byte[] crypt(
      int mode, byte[] input, byte[] masterKey, byte[] keyId, byte[] wrapContext) {
    validate(masterKey, keyId, wrapContext, input);
    byte[] key = null;
    byte[] nonce = null;
    try {
      key = derive(masterKey, KEY_LABEL, keyId);
      nonce = Arrays.copyOf(derive(masterKey, NONCE_LABEL, wrapContext), 12);
      Cipher cipher = Cipher.getInstance(TRANSFORMATION);
      cipher.init(mode, new SecretKeySpec(key, "AES"), new GCMParameterSpec(TAG_BITS, nonce));
      cipher.updateAAD(wrapContext);
      return cipher.doFinal(input);
    } catch (AEADBadTagException e) {
      throw new SecureFormatException(SecureFormatError.AUTHENTICATION_FAILED, e);
    } catch (GeneralSecurityException e) {
      throw new SecureFormatException(SecureFormatError.KEY_UNAVAILABLE, e);
    } finally {
      if (key != null) {
        Arrays.fill(key, (byte) 0);
      }
      if (nonce != null) {
        Arrays.fill(nonce, (byte) 0);
      }
    }
  }

  private static byte[] derive(byte[] masterKey, byte[] label, byte[] context)
      throws GeneralSecurityException {
    Mac mac = Mac.getInstance(HMAC);
    mac.init(new SecretKeySpec(MessageDigest.getInstance("SHA-256").digest(masterKey), HMAC));
    mac.update(label);
    mac.update((byte) 0);
    return mac.doFinal(context);
  }

  private static void validate(byte[] masterKey, byte[] keyId, byte[] context, byte[] input) {
    if (masterKey == null
        || masterKey.length < 16
        || keyId == null
        || keyId.length == 0
        || context == null
        || context.length == 0
        || input == null
        || input.length == 0) {
      throw new SecureFormatException(SecureFormatError.KEY_UNAVAILABLE);
    }
  }
}
