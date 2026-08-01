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
import java.util.Arrays;

/** Bounded but unauthenticated CSH1 fields used only to locate and invoke the key provider. */
public final class UnverifiedCryptoHeader {

  private final int requiredFlags;
  private final int optionalFlags;
  private final int headerKeyEpoch;
  private final byte[] fileId;
  private final long fileEpoch;
  private final long externalGeneration;
  private final LeakageMode leakageMode;
  private final byte[] keyId;
  private final byte[] wrapMetadata;
  private final byte[] wrappedRootDek;
  private final byte[] authenticationPreamble;
  private final byte[] headerTag;
  private final byte[] encoded;

  UnverifiedCryptoHeader(
      int requiredFlags,
      int optionalFlags,
      int headerKeyEpoch,
      byte[] fileId,
      long fileEpoch,
      long externalGeneration,
      LeakageMode leakageMode,
      byte[] keyId,
      byte[] wrapMetadata,
      byte[] wrappedRootDek,
      byte[] authenticationPreamble,
      byte[] headerTag,
      byte[] encoded) {
    this.requiredFlags = requiredFlags;
    this.optionalFlags = optionalFlags;
    this.headerKeyEpoch = headerKeyEpoch;
    this.fileId = Arrays.copyOf(fileId, fileId.length);
    this.fileEpoch = fileEpoch;
    this.externalGeneration = externalGeneration;
    this.leakageMode = leakageMode;
    this.keyId = Arrays.copyOf(keyId, keyId.length);
    this.wrapMetadata = Arrays.copyOf(wrapMetadata, wrapMetadata.length);
    this.wrappedRootDek = Arrays.copyOf(wrappedRootDek, wrappedRootDek.length);
    this.authenticationPreamble =
        Arrays.copyOf(authenticationPreamble, authenticationPreamble.length);
    this.headerTag = Arrays.copyOf(headerTag, headerTag.length);
    this.encoded = Arrays.copyOf(encoded, encoded.length);
  }

  public int getRequiredFlags() {
    return requiredFlags;
  }

  public int getOptionalFlags() {
    return optionalFlags;
  }

  public int getHeaderKeyEpoch() {
    return headerKeyEpoch;
  }

  public byte[] getFileId() {
    return Arrays.copyOf(fileId, fileId.length);
  }

  public long getFileEpoch() {
    return fileEpoch;
  }

  public long getExternalGeneration() {
    return externalGeneration;
  }

  public LeakageMode getLeakageMode() {
    return leakageMode;
  }

  public byte[] getKeyId() {
    return Arrays.copyOf(keyId, keyId.length);
  }

  public byte[] getWrapMetadata() {
    return Arrays.copyOf(wrapMetadata, wrapMetadata.length);
  }

  public byte[] getWrappedRootDek() {
    return Arrays.copyOf(wrappedRootDek, wrappedRootDek.length);
  }

  public byte[] getKeyWrapContext() {
    return CryptoHeaderCodec.keyWrapContext(fileId, fileEpoch, headerKeyEpoch, keyId);
  }

  public ByteBuffer getEncoded() {
    return ByteBuffer.wrap(encoded).asReadOnlyBuffer();
  }

  byte[] getAuthenticationPreamble() {
    return Arrays.copyOf(authenticationPreamble, authenticationPreamble.length);
  }

  byte[] getHeaderTag() {
    return Arrays.copyOf(headerTag, headerTag.length);
  }
}
