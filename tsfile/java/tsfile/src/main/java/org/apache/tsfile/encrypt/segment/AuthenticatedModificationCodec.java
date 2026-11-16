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

import org.apache.tsfile.common.conf.TSFileConfig;
import org.apache.tsfile.file.MetaMarker;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;

/** File-bound chained authentication for deletion records. Valid-prefix replay is not detected. */
public final class AuthenticatedModificationCodec implements AutoCloseable {
  public static final int HEADER = 0x434D4431; // CMD1
  public static final int TAG_BYTES = 32;
  public static final int MAX_RECORD_BYTES = 16 * 1024 * 1024;
  private final byte[] key;
  private final boolean compaction;

  AuthenticatedModificationCodec(byte[] key, boolean compaction) {
    this.key = key;
    this.compaction = compaction;
  }

  /** Reads only the immutable authenticated prefix; works before the TsFile footer is written. */
  public static AuthenticatedModificationCodec open(
      Path file, AuthenticatedTsFileConfig config, boolean compaction) throws IOException {
    try (DataInputStream input = new DataInputStream(Files.newInputStream(file))) {
      byte[] magic = TSFileConfig.MAGIC_STRING.getBytes(TSFileConfig.STRING_CHARSET);
      if (!Arrays.equals(input.readNBytes(magic.length), magic)
          || input.readByte() != TSFileConfig.VERSION_NUMBER_V5) {
        throw new IOException("Deletion log requires an authenticated TsFile");
      }
      byte[] preamble = input.readNBytes(8);
      if (preamble.length != 8) {
        throw new EOFException("Incomplete TsFile crypto header");
      }
      int length = ByteBuffer.wrap(preamble).getInt(4);
      if (length < 8 || length > CryptoHeaderCodec.MAX_HEADER_SIZE) {
        throw new IOException("Invalid TsFile crypto header length");
      }
      byte[] header = Arrays.copyOf(preamble, length);
      input.readFully(header, 8, length - 8);
      if (input.readByte() != MetaMarker.CRYPTO_EPOCH) {
        throw new IOException("Missing TsFile crypto epoch");
      }
      byte[] epoch = new byte[EpochReservationCodec.RECORD_SIZE];
      input.readFully(epoch);
      try (AuthenticatedTsFileReaderSession session =
          AuthenticatedTsFileReaderSession.openPrefix(
              config, ByteBuffer.wrap(header), ByteBuffer.wrap(epoch))) {
        return session.modificationCodec(compaction);
      }
    }
  }

  public Chain newChain() {
    try {
      Mac mac = Mac.getInstance("HmacSHA256");
      mac.init(new SecretKeySpec(key, "HmacSHA256"));
      return new Chain(mac, compaction);
    } catch (GeneralSecurityException e) {
      throw new SecureFormatException(SecureFormatError.KEY_UNAVAILABLE, e);
    }
  }

  @Override
  public void close() {
    Arrays.fill(key, (byte) 0);
  }

  /** One sequential reader or writer, with a single tag of in-memory chaining state. */
  public static final class Chain {
    private final Mac mac;
    private byte[] previous;

    private Chain(Mac mac, boolean compaction) {
      this.mac = mac;
      previous =
          mac.doFinal(
              ByteBuffer.allocate(5).putInt(HEADER).put((byte) (compaction ? 1 : 0)).array());
    }

    public void readHeader(InputStream input) throws IOException {
      if (new DataInputStream(input).readInt() != HEADER) {
        throw new IOException("Unauthenticated or malformed deletion log");
      }
    }

    /** Returns null only at a complete record boundary, never for an incomplete record. */
    public byte[] read(InputStream input) throws IOException {
      int first = input.read();
      if (first < 0) {
        return null;
      }
      DataInputStream data = new DataInputStream(input);
      int length =
          (first << 24)
              | (data.readUnsignedByte() << 16)
              | (data.readUnsignedByte() << 8)
              | data.readUnsignedByte();
      checkLength(length);
      byte[] payload = new byte[length];
      data.readFully(payload);
      byte[] tag = new byte[TAG_BYTES];
      data.readFully(tag);
      if (!MessageDigest.isEqual(tag, authenticate(payload))) {
        throw new IOException("Deletion log authentication failed");
      }
      previous = tag;
      return payload;
    }

    public long write(OutputStream output, byte[] payload) throws IOException {
      checkLength(payload.length);
      byte[] tag = authenticate(payload);
      DataOutputStream data = new DataOutputStream(output);
      data.writeInt(payload.length);
      data.write(payload);
      data.write(tag);
      previous = tag;
      return Integer.BYTES + (long) payload.length + TAG_BYTES;
    }

    private byte[] authenticate(byte[] payload) {
      mac.update(previous);
      mac.update(ByteBuffer.allocate(Integer.BYTES).putInt(payload.length).array());
      return mac.doFinal(payload);
    }

    private static void checkLength(int length) throws IOException {
      if (length <= 0 || length > MAX_RECORD_BYTES) {
        throw new IOException("Invalid deletion record length: " + length);
      }
    }
  }
}
