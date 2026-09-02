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

/** Capability object produced only after successful descriptor/AAD/tag verification. */
public final class VerifiedCompressedSegment implements AutoCloseable {

  private final SegmentDescriptor descriptor;
  private final byte[] plaintext;
  private final FileCryptoContext context;
  private boolean closed;

  VerifiedCompressedSegment(SegmentDescriptor descriptor, byte[] plaintext) {
    this(descriptor, plaintext, null);
  }

  VerifiedCompressedSegment(
      SegmentDescriptor descriptor, byte[] plaintext, FileCryptoContext context) {
    this.descriptor = descriptor;
    this.plaintext = plaintext;
    this.context = context;
  }

  public SegmentDescriptor getDescriptor() {
    ensureOpen();
    return descriptor;
  }

  public ByteBuffer getPlaintext() {
    ensureOpen();
    return ByteBuffer.wrap(plaintext).asReadOnlyBuffer();
  }

  @Override
  public synchronized void close() {
    if (!closed) {
      if (context == null) {
        Arrays.fill(plaintext, (byte) 0);
      } else {
        context.releasePlaintextBuffer(plaintext);
      }
      closed = true;
    }
  }

  private void ensureOpen() {
    if (closed) {
      throw new IllegalStateException("Verified segment is closed");
    }
  }
}
