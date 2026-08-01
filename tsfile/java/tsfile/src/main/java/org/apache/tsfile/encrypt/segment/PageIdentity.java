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
import java.nio.ByteOrder;
import java.security.MessageDigest;
import java.util.Arrays;

/** Canonical common identity authenticated by one page directory. */
public final class PageIdentity {

  public static final int SERIALIZED_SIZE = 80;
  private static final short VERSION = 1;
  private static final byte DIRECTORY_DOMAIN = 3;

  private final byte[] fileId;
  private final long fileEpoch;
  private final int manifestGeneration;
  private final int chunkGroupOrdinal;
  private final int chunkOrdinal;
  private final int pageOrdinal;
  private final int columnOrdinal;
  private final byte[] measurementCommitment;

  public PageIdentity(
      byte[] fileId,
      long fileEpoch,
      int manifestGeneration,
      int chunkGroupOrdinal,
      int chunkOrdinal,
      int pageOrdinal,
      int columnOrdinal,
      byte[] measurementCommitment) {
    if (fileId == null
        || fileId.length != 16
        || manifestGeneration <= 0
        || chunkGroupOrdinal < 0
        || chunkOrdinal < 0
        || pageOrdinal < 0
        || columnOrdinal < 0
        || measurementCommitment == null
        || measurementCommitment.length != 32) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    this.fileId = Arrays.copyOf(fileId, fileId.length);
    this.fileEpoch = fileEpoch;
    this.manifestGeneration = manifestGeneration;
    this.chunkGroupOrdinal = chunkGroupOrdinal;
    this.chunkOrdinal = chunkOrdinal;
    this.pageOrdinal = pageOrdinal;
    this.columnOrdinal = columnOrdinal;
    this.measurementCommitment = Arrays.copyOf(measurementCommitment, measurementCommitment.length);
  }

  public static PageIdentity fromDescriptor(SegmentDescriptor descriptor) {
    return new PageIdentity(
        descriptor.getFileId(),
        descriptor.getFileEpoch(),
        descriptor.getManifestGeneration(),
        descriptor.getChunkGroupOrdinal(),
        descriptor.getChunkOrdinal(),
        descriptor.getPageOrdinal(),
        descriptor.getColumnOrdinal(),
        descriptor.getMeasurementIdentityCommitment());
  }

  public byte[] serialize() {
    return ByteBuffer.allocate(SERIALIZED_SIZE)
        .order(ByteOrder.BIG_ENDIAN)
        .putShort(VERSION)
        .put(DIRECTORY_DOMAIN)
        .put((byte) 0)
        .put(fileId)
        .putLong(fileEpoch)
        .putInt(manifestGeneration)
        .putInt(chunkGroupOrdinal)
        .putInt(chunkOrdinal)
        .putInt(pageOrdinal)
        .putInt(columnOrdinal)
        .put(measurementCommitment)
        .array();
  }

  public static PageIdentity deserialize(ByteBuffer input) {
    if (input.remaining() < SERIALIZED_SIZE) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    ByteOrder originalOrder = input.order();
    input.order(ByteOrder.BIG_ENDIAN);
    try {
      if (input.getShort() != VERSION || input.get() != DIRECTORY_DOMAIN || input.get() != 0) {
        throw new SecureFormatException(SecureFormatError.UNSUPPORTED_SECURE_VERSION);
      }
      byte[] fileId = bytes(input, 16);
      long fileEpoch = input.getLong();
      int generation = input.getInt();
      int chunkGroup = input.getInt();
      int chunk = input.getInt();
      int page = input.getInt();
      int column = input.getInt();
      return new PageIdentity(
          fileId, fileEpoch, generation, chunkGroup, chunk, page, column, bytes(input, 32));
    } finally {
      input.order(originalOrder);
    }
  }

  public void verify(SegmentDescriptor descriptor) {
    if (!MessageDigest.isEqual(serialize(), fromDescriptor(descriptor).serialize())) {
      throw new SecureFormatException(SecureFormatError.IDENTITY_MISMATCH);
    }
  }

  public byte[] getFileId() {
    return Arrays.copyOf(fileId, fileId.length);
  }

  public long getFileEpoch() {
    return fileEpoch;
  }

  public int getManifestGeneration() {
    return manifestGeneration;
  }

  public int getChunkGroupOrdinal() {
    return chunkGroupOrdinal;
  }

  public int getChunkOrdinal() {
    return chunkOrdinal;
  }

  public int getPageOrdinal() {
    return pageOrdinal;
  }

  public int getColumnOrdinal() {
    return columnOrdinal;
  }

  public byte[] getMeasurementCommitment() {
    return Arrays.copyOf(measurementCommitment, measurementCommitment.length);
  }

  private static byte[] bytes(ByteBuffer input, int length) {
    byte[] value = new byte[length];
    input.get(value);
    return value;
  }
}
