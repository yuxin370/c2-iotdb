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

/** Authenticated early-file CSH1 identity and wrapped-root-DEK record. */
public final class CryptoHeaderV1 {

  private final UnverifiedCryptoHeader verified;

  CryptoHeaderV1(UnverifiedCryptoHeader verified) {
    this.verified = verified;
  }

  public int getRequiredFlags() {
    return verified.getRequiredFlags();
  }

  public int getOptionalFlags() {
    return verified.getOptionalFlags();
  }

  public int getHeaderKeyEpoch() {
    return verified.getHeaderKeyEpoch();
  }

  public byte[] getFileId() {
    return verified.getFileId();
  }

  public long getFileEpoch() {
    return verified.getFileEpoch();
  }

  public long getExternalGeneration() {
    return verified.getExternalGeneration();
  }

  public LeakageMode getLeakageMode() {
    return verified.getLeakageMode();
  }

  public byte[] getKeyId() {
    return verified.getKeyId();
  }

  public byte[] getWrapMetadata() {
    return verified.getWrapMetadata();
  }

  public byte[] getWrappedRootDek() {
    return verified.getWrappedRootDek();
  }

  public byte[] getKeyWrapContext() {
    return verified.getKeyWrapContext();
  }

  public ByteBuffer getEncoded() {
    return verified.getEncoded();
  }
}
