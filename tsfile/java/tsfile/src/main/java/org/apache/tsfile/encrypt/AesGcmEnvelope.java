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
package org.apache.tsfile.encrypt;

import org.apache.tsfile.exception.encrypt.EncryptException;
import org.apache.tsfile.i18n.Messages;

import java.nio.ByteBuffer;
import java.util.Arrays;

/**
 * Prototype AGCM v1 envelope retained only for explicit legacy migration/testing. Production
 * authenticated-segment files use ASC1 and reject this format.
 */
@Deprecated
public final class AesGcmEnvelope {

  static final int MAGIC = 0x4147434D; // AGCM
  public static final byte VERSION_1 = 1;
  public static final int NONCE_LENGTH = 12;
  public static final int TAG_LENGTH = 16;
  static final int FIXED_HEADER_LENGTH = Integer.BYTES + Byte.BYTES + Integer.BYTES + 2;

  private AesGcmEnvelope() {}

  public static int serializedSize(int plaintextSize) {
    if (plaintextSize < 0) {
      throw new EncryptException(
          Messages.format("error.encrypt.aes_gcm_negative_size", plaintextSize));
    }
    return FIXED_HEADER_LENGTH + NONCE_LENGTH + plaintextSize + TAG_LENGTH;
  }

  static void writeHeader(ByteBuffer destination, int ciphertextSize, byte[] nonce) {
    destination.putInt(MAGIC);
    destination.put(VERSION_1);
    destination.putInt(ciphertextSize);
    destination.put((byte) nonce.length);
    destination.put((byte) TAG_LENGTH);
    destination.put(nonce);
  }

  static byte[] authenticatedHeader(int ciphertextSize, byte[] nonce) {
    ByteBuffer header = ByteBuffer.allocate(FIXED_HEADER_LENGTH + nonce.length);
    writeHeader(header, ciphertextSize, nonce);
    return header.array();
  }

  /** Inspects envelope metadata without decrypting the ciphertext. */
  public static Metadata inspect(ByteBuffer source) {
    ByteBuffer input = source.duplicate();
    int start = input.position();
    if (input.remaining() < FIXED_HEADER_LENGTH) {
      throw invalidEnvelope();
    }
    if (input.getInt() != MAGIC) {
      throw new EncryptException(Messages.get("error.encrypt.aes_gcm_bad_magic"));
    }
    byte version = input.get();
    if (version != VERSION_1) {
      throw new EncryptException(
          Messages.format("error.encrypt.aes_gcm_unsupported_version", version));
    }
    int ciphertextSize = input.getInt();
    int nonceLength = Byte.toUnsignedInt(input.get());
    int tagLength = Byte.toUnsignedInt(input.get());
    if (ciphertextSize < 0 || nonceLength != NONCE_LENGTH || tagLength != TAG_LENGTH) {
      throw invalidEnvelope();
    }
    long totalSize = (long) FIXED_HEADER_LENGTH + nonceLength + ciphertextSize + tagLength;
    if (totalSize > input.limit() - start) {
      throw invalidEnvelope();
    }
    byte[] nonce = new byte[nonceLength];
    input.get(nonce);
    int ciphertextOffset = input.position();
    int tagOffset = ciphertextOffset + ciphertextSize;
    byte[] tag = new byte[tagLength];
    ByteBuffer tagBuffer = source.duplicate();
    tagBuffer.position(tagOffset);
    tagBuffer.get(tag);
    return new Metadata(
        version,
        ciphertextSize,
        nonce,
        tag,
        start,
        ciphertextOffset,
        tagOffset,
        Math.toIntExact(totalSize));
  }

  private static EncryptException invalidEnvelope() {
    return new EncryptException(Messages.get("error.encrypt.aes_gcm_invalid_envelope"));
  }

  /** Immutable public metadata recorded by an AES-GCM envelope. */
  public static final class Metadata {
    private final byte encryptionVersion;
    private final int ciphertextSize;
    private final byte[] nonce;
    private final byte[] tag;
    private final int envelopeOffset;
    private final int ciphertextOffset;
    private final int tagOffset;
    private final int serializedSize;

    private Metadata(
        byte encryptionVersion,
        int ciphertextSize,
        byte[] nonce,
        byte[] tag,
        int envelopeOffset,
        int ciphertextOffset,
        int tagOffset,
        int serializedSize) {
      this.encryptionVersion = encryptionVersion;
      this.ciphertextSize = ciphertextSize;
      this.nonce = nonce;
      this.tag = tag;
      this.envelopeOffset = envelopeOffset;
      this.ciphertextOffset = ciphertextOffset;
      this.tagOffset = tagOffset;
      this.serializedSize = serializedSize;
    }

    public byte getEncryptionVersion() {
      return encryptionVersion;
    }

    public int getCiphertextSize() {
      return ciphertextSize;
    }

    public byte[] getNonce() {
      return Arrays.copyOf(nonce, nonce.length);
    }

    public byte[] getTag() {
      return Arrays.copyOf(tag, tag.length);
    }

    int getEnvelopeOffset() {
      return envelopeOffset;
    }

    int getCiphertextOffset() {
      return ciphertextOffset;
    }

    int getTagOffset() {
      return tagOffset;
    }

    public int getSerializedSize() {
      return serializedSize;
    }
  }
}
