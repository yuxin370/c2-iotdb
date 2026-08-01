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

/** Authenticated CER1 counter reservation that has either been read or forced to stable storage. */
public final class EpochReservationV1 {

  private final int manifestGeneration;
  private final int keyEpoch;
  private final int nonceDomain;
  private final long firstCounter;
  private final long counterLimit;
  private final byte[] previousManifestRoot;
  private final byte[] encoded;

  EpochReservationV1(
      int manifestGeneration,
      int keyEpoch,
      int nonceDomain,
      long firstCounter,
      long counterLimit,
      byte[] previousManifestRoot,
      byte[] encoded) {
    this.manifestGeneration = manifestGeneration;
    this.keyEpoch = keyEpoch;
    this.nonceDomain = nonceDomain;
    this.firstCounter = firstCounter;
    this.counterLimit = counterLimit;
    this.previousManifestRoot = Arrays.copyOf(previousManifestRoot, previousManifestRoot.length);
    this.encoded = Arrays.copyOf(encoded, encoded.length);
  }

  public int getManifestGeneration() {
    return manifestGeneration;
  }

  public int getKeyEpoch() {
    return keyEpoch;
  }

  public int getNonceDomain() {
    return nonceDomain;
  }

  public long getFirstCounter() {
    return firstCounter;
  }

  public long getCounterLimit() {
    return counterLimit;
  }

  public byte[] getPreviousManifestRoot() {
    return Arrays.copyOf(previousManifestRoot, previousManifestRoot.length);
  }

  public ByteBuffer getEncoded() {
    return ByteBuffer.wrap(encoded).asReadOnlyBuffer();
  }

  NonceAllocator activate(FileCryptoContext context) {
    context.registerEpoch(keyEpoch, nonceDomain);
    return new NonceAllocator(keyEpoch, nonceDomain, firstCounter, counterLimit);
  }
}
