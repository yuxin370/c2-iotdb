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
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.util.Arrays;

/** Encoding-agnostic AES-256-GCM seal/open for CCDB-AS-1.0 segments. */
public final class AuthenticatedSegmentCodec {

  private static final String TRANSFORMATION = "AES/GCM/NoPadding";
  private static final int TAG_LENGTH_BITS = SegmentDescriptor.GCM_TAG_SIZE * Byte.SIZE;

  private final FileCryptoContext context;

  public AuthenticatedSegmentCodec(FileCryptoContext context) {
    this.context = context;
  }

  public EncryptedSegment seal(SegmentDescriptor descriptor, byte[] plaintext) {
    if (plaintext == null) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    return seal(descriptor, ByteBuffer.wrap(plaintext));
  }

  public EncryptedSegment seal(SegmentDescriptor descriptor, ByteBuffer plaintext) {
    if (descriptor == null || plaintext == null) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    context.verifyIdentity(descriptor);
    ByteBuffer input = plaintext.duplicate();
    if (input.remaining() != descriptor.getPlaintextLength()
        || descriptor.getCiphertextLength()
            != descriptor.getPlaintextLength() + SegmentDescriptor.GCM_TAG_SIZE) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    byte[] key = context.deriveKey(KeyPurpose.SEGMENT, descriptor.getKeyEpoch());
    byte[] ciphertext = new byte[descriptor.getCiphertextLength()];
    boolean sealed = false;
    try {
      Cipher cipher = cipher(Cipher.ENCRYPT_MODE, descriptor, key);
      int produced = cipher.doFinal(input, ByteBuffer.wrap(ciphertext));
      if (produced != ciphertext.length) {
        throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
      }
      context.telemetry().record(SecureTelemetry.Event.SEGMENT_SEALED, 1, ciphertext.length);
      sealed = true;
      return new EncryptedSegment(descriptor, ByteBuffer.wrap(ciphertext));
    } catch (GeneralSecurityException e) {
      throw new SecureFormatException(SecureFormatError.KEY_UNAVAILABLE, e);
    } finally {
      Arrays.fill(key, (byte) 0);
      if (!sealed) {
        Arrays.fill(ciphertext, (byte) 0);
      }
    }
  }

  public VerifiedCompressedSegment open(EncryptedSegment encryptedSegment) {
    SegmentDescriptor descriptor = encryptedSegment.getDescriptor();
    context.verifyIdentity(descriptor);
    if (descriptor.getCiphertextLength()
        != descriptor.getPlaintextLength() + SegmentDescriptor.GCM_TAG_SIZE) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    ByteBuffer input = encryptedSegment.getCiphertext();
    int ciphertextLength = input.remaining();
    byte[] key = context.deriveKey(KeyPurpose.SEGMENT, descriptor.getKeyEpoch());
    byte[] plaintext = new byte[descriptor.getPlaintextLength()];
    boolean opened = false;
    try {
      Cipher cipher = cipher(Cipher.DECRYPT_MODE, descriptor, key);
      int produced = cipher.doFinal(input, ByteBuffer.wrap(plaintext));
      if (produced != plaintext.length) {
        throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
      }
      context.telemetry().record(SecureTelemetry.Event.SEGMENT_OPENED, 1, ciphertextLength);
      opened = true;
      return new VerifiedCompressedSegment(descriptor, plaintext);
    } catch (AEADBadTagException e) {
      context
          .telemetry()
          .record(SecureTelemetry.Event.AUTHENTICATION_REJECTED, 1, ciphertextLength);
      throw new SecureFormatException(SecureFormatError.AUTHENTICATION_FAILED, e);
    } catch (GeneralSecurityException e) {
      context
          .telemetry()
          .record(SecureTelemetry.Event.AUTHENTICATION_REJECTED, 1, ciphertextLength);
      throw new SecureFormatException(SecureFormatError.AUTHENTICATION_FAILED, e);
    } finally {
      Arrays.fill(key, (byte) 0);
      if (!opened) {
        Arrays.fill(plaintext, (byte) 0);
      }
    }
  }

  private Cipher cipher(int mode, SegmentDescriptor descriptor, byte[] key)
      throws GeneralSecurityException {
    Cipher cipher = Cipher.getInstance(TRANSFORMATION);
    cipher.init(
        mode,
        new SecretKeySpec(key, "AES"),
        new GCMParameterSpec(
            TAG_LENGTH_BITS,
            context.nonce(descriptor.getKeyEpoch(), descriptor.getNonceCounter())));
    cipher.updateAAD(AadEncoder.encodeSegment(descriptor));
    return cipher;
  }
}
