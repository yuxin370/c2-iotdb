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

package org.apache.tsfile.read.reader;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;

/** Serves standard metadata from the exact bytes authenticated when the file was opened. */
public final class AuthenticatedMetadataInput implements TsFileInput {

  private final TsFileInput input;
  private final long metadataOffset;
  private final long metadataEnd;
  private final ByteBuffer metadata;

  /** The caller transfers ownership of the already verified metadata buffer. */
  public AuthenticatedMetadataInput(TsFileInput input, long offset, ByteBuffer verifiedMetadata) {
    this.input = input;
    metadataOffset = offset;
    metadata = verifiedMetadata.slice().asReadOnlyBuffer();
    metadataEnd = Math.addExact(offset, metadata.remaining());
  }

  /** Returns a zero-copy view for a range wholly contained in the verified metadata. */
  public ByteBuffer metadataSlice(long position, int length) {
    if (position < metadataOffset || position > metadataEnd || length > metadataEnd - position) {
      return null;
    }
    ByteBuffer view = metadata.duplicate();
    view.position((int) (position - metadataOffset));
    view.limit(view.position() + length);
    return view.slice();
  }

  @Override
  public int read(ByteBuffer dst, long position) throws IOException {
    if (!dst.hasRemaining()) {
      return 0;
    }
    if (position >= metadataOffset && position < metadataEnd) {
      int length = (int) Math.min(dst.remaining(), metadataEnd - position);
      dst.put(metadataSlice(position, length));
      return length;
    }
    int limit = dst.limit();
    if (position < metadataOffset && dst.remaining() > metadataOffset - position) {
      dst.limit(dst.position() + (int) (metadataOffset - position));
    }
    try {
      return input.read(dst, position);
    } finally {
      dst.limit(limit);
    }
  }

  @Override
  public int read(ByteBuffer dst) throws IOException {
    long position = input.position();
    int count = read(dst, position);
    if (count > 0) {
      input.position(position + count);
    }
    return count;
  }

  @Override
  public long size() throws IOException {
    return input.size();
  }

  @Override
  public long position() throws IOException {
    return input.position();
  }

  @Override
  public TsFileInput position(long position) throws IOException {
    input.position(position);
    return this;
  }

  @Override
  public InputStream wrapAsInputStream() {
    return new InputStream() {
      private final byte[] singleByte = new byte[1];

      @Override
      public int read() throws IOException {
        return read(singleByte, 0, 1) < 0 ? -1 : Byte.toUnsignedInt(singleByte[0]);
      }

      @Override
      public int read(byte[] bytes, int offset, int length) throws IOException {
        return AuthenticatedMetadataInput.this.read(ByteBuffer.wrap(bytes, offset, length));
      }

      @Override
      public long skip(long count) throws IOException {
        if (count <= 0) {
          return 0;
        }
        long position = input.position();
        long skipped = Math.min(count, Math.max(0, input.size() - position));
        input.position(position + skipped);
        return skipped;
      }

      @Override
      public void close() throws IOException {
        AuthenticatedMetadataInput.this.close();
      }
    };
  }

  @Override
  public void close() throws IOException {
    input.close();
  }

  @Override
  public String getFilePath() {
    return input.getFilePath();
  }
}
