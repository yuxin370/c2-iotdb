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
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/** Immutable completed manifest plaintext and ordered page commitments. */
public final class FileManifestV1 {

  public static final int COMPLETION_MARKER = 0xC0DEC0DE;
  public static final int COMPACT_DIGEST_SIZE = 16;
  public static final int PAGE_RECORD_SIZE = 196;
  private static final int PAGE_RECORD_COMMITMENT_SIZE = 164;
  public static final int MAX_PAGE_RECORDS = 262_144;

  private final byte[] fileId;
  private final long fileEpoch;
  private final long externalGeneration;
  private final int generation;
  private final byte[] cryptoHeaderDigest;
  private final byte[] latestEpochRecordDigest;
  private final byte[] previousManifestRoot;
  private final long standardMetadataOffset;
  private final long standardMetadataLength;
  private final byte[] standardMetadataDigest;
  private final long totalLogicalEnd;
  private final LeakageMode leakageMode;
  private final int approvedFlags;
  private final List<PageRecord> pages;
  private final long totalSegmentCount;
  private final byte[] directoryRoot;

  private FileManifestV1(Builder builder) {
    fileId = exactCopy(builder.fileId, 16);
    fileEpoch = builder.fileEpoch;
    externalGeneration = builder.externalGeneration;
    generation = builder.generation;
    cryptoHeaderDigest = exactCopy(builder.cryptoHeaderDigest, 32);
    latestEpochRecordDigest = exactCopy(builder.latestEpochRecordDigest, 32);
    previousManifestRoot = exactCopy(builder.previousManifestRoot, 32);
    standardMetadataOffset = builder.standardMetadataOffset;
    standardMetadataLength = builder.standardMetadataLength;
    standardMetadataDigest = exactCopy(builder.standardMetadataDigest, 32);
    totalLogicalEnd = builder.totalLogicalEnd;
    leakageMode = builder.leakageMode;
    approvedFlags = builder.approvedFlags;
    pages = Collections.unmodifiableList(new ArrayList<>(builder.pages));
    long segmentCount = 0;
    for (PageRecord page : pages) {
      segmentCount = checkedAdd(segmentCount, page.segmentCount);
    }
    totalSegmentCount = segmentCount;
    directoryRoot = computeDirectoryRoot(pages);
    validate();
  }

  public static Builder builder(
      byte[] fileId,
      long fileEpoch,
      long externalGeneration,
      int generation,
      LeakageMode leakageMode) {
    return new Builder(fileId, fileEpoch, externalGeneration, generation, leakageMode);
  }

  private void validate() {
    if (generation <= 0
        || leakageMode == null
        || standardMetadataOffset < 0
        || standardMetadataLength < 0
        || totalLogicalEnd < 0
        || pages.size() > MAX_PAGE_RECORDS) {
      malformed();
    }
    long previousBodyEnd = 0;
    byte[] previousIdentity = null;
    for (PageRecord page : pages) {
      PageIdentity identity = page.pageIdentity;
      if (!MessageDigest.isEqual(fileId, identity.getFileId())
          || fileEpoch != identity.getFileEpoch()
          || identity.getManifestGeneration() > generation) {
        throw new SecureFormatException(SecureFormatError.IDENTITY_MISMATCH);
      }
      long bodyEnd = checkedAdd(page.bodyOffset, page.bodyLength);
      long logicalEnd = checkedAdd(page.logicalStart, page.logicalCount);
      if (page.bodyOffset < previousBodyEnd || logicalEnd > totalLogicalEnd) {
        malformed();
      }
      byte[] currentIdentity = identity.serialize();
      if (previousIdentity != null && compareUnsigned(previousIdentity, currentIdentity) >= 0) {
        malformed();
      }
      previousIdentity = currentIdentity;
      previousBodyEnd = bodyEnd;
    }
  }

  static byte[] computeDirectoryRoot(List<PageRecord> pages) {
    ByteBuffer canonical =
        ByteBuffer.allocate(Math.multiplyExact(pages.size(), PAGE_RECORD_COMMITMENT_SIZE));
    for (PageRecord page : pages) {
      canonical.put(page.serializeCommitment());
    }
    return SegmentHashes.sha256(ByteBuffer.wrap(canonical.array()));
  }

  static byte[] computeLegacyDirectoryRoot(List<PageRecord> pages) {
    ByteBuffer canonical = ByteBuffer.allocate(Math.multiplyExact(pages.size(), PAGE_RECORD_SIZE));
    for (PageRecord page : pages) {
      canonical.put(page.serialize());
    }
    return SegmentHashes.sha256(ByteBuffer.wrap(canonical.array()));
  }

  private static int compareUnsigned(byte[] left, byte[] right) {
    for (int i = 0; i < left.length; i++) {
      int comparison = Integer.compare(Byte.toUnsignedInt(left[i]), Byte.toUnsignedInt(right[i]));
      if (comparison != 0) {
        return comparison;
      }
    }
    return 0;
  }

  private static long checkedAdd(long left, long right) {
    try {
      return Math.addExact(left, right);
    } catch (ArithmeticException e) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT, e);
    }
  }

  private static byte[] exactCopy(byte[] value, int expectedLength) {
    if (value == null || value.length != expectedLength) {
      malformed();
    }
    return Arrays.copyOf(value, value.length);
  }

  private static void malformed() {
    throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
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

  public int getGeneration() {
    return generation;
  }

  public byte[] getCryptoHeaderDigest() {
    return Arrays.copyOf(cryptoHeaderDigest, cryptoHeaderDigest.length);
  }

  public byte[] getLatestEpochRecordDigest() {
    return Arrays.copyOf(latestEpochRecordDigest, latestEpochRecordDigest.length);
  }

  public byte[] getPreviousManifestRoot() {
    return Arrays.copyOf(previousManifestRoot, previousManifestRoot.length);
  }

  public long getStandardMetadataOffset() {
    return standardMetadataOffset;
  }

  public long getStandardMetadataLength() {
    return standardMetadataLength;
  }

  public byte[] getStandardMetadataDigest() {
    return Arrays.copyOf(standardMetadataDigest, standardMetadataDigest.length);
  }

  public long getTotalLogicalEnd() {
    return totalLogicalEnd;
  }

  public LeakageMode getLeakageMode() {
    return leakageMode;
  }

  public int getApprovedFlags() {
    return approvedFlags;
  }

  public long getTotalPageCount() {
    return pages.size();
  }

  public long getTotalDirectoryCount() {
    return pages.size();
  }

  public long getTotalSegmentCount() {
    return totalSegmentCount;
  }

  public List<PageRecord> getPages() {
    return pages;
  }

  public byte[] getDirectoryRoot() {
    return Arrays.copyOf(directoryRoot, directoryRoot.length);
  }

  /** Exact commitment to one page body, its standard header and authenticated directory. */
  public static final class PageRecord {
    private final PageIdentity pageIdentity;
    private final long bodyOffset;
    private final long bodyLength;
    private final byte[] pageHeaderDigest;
    private final byte[] authenticatedDirectoryDigest;
    private final long logicalStart;
    private final int logicalCount;
    private final int selectionFlags;
    private final long timeMin;
    private final long timeMax;
    private final int segmentCount;

    public PageRecord(
        PageIdentity pageIdentity,
        long bodyOffset,
        long bodyLength,
        byte[] pageHeaderDigest,
        byte[] authenticatedDirectoryDigest,
        long logicalStart,
        int logicalCount,
        int selectionFlags,
        long timeMin,
        long timeMax,
        int segmentCount) {
      if (pageIdentity == null
          || bodyOffset < 0
          || bodyLength <= 0
          || logicalStart < 0
          || logicalCount < 0
          || segmentCount <= 0) {
        malformed();
      }
      boolean hasTime = (selectionFlags & SegmentDescriptor.TIME_RANGE_PRESENT) != 0;
      if ((hasTime && timeMin > timeMax) || (!hasTime && (timeMin != 0 || timeMax != 0))) {
        malformed();
      }
      this.pageIdentity = pageIdentity;
      this.bodyOffset = bodyOffset;
      this.bodyLength = bodyLength;
      this.pageHeaderDigest = commitmentCopy(pageHeaderDigest);
      this.authenticatedDirectoryDigest = commitmentCopy(authenticatedDirectoryDigest);
      this.logicalStart = logicalStart;
      this.logicalCount = logicalCount;
      this.selectionFlags = selectionFlags;
      this.timeMin = timeMin;
      this.timeMax = timeMax;
      this.segmentCount = segmentCount;
    }

    byte[] serialize() {
      if (pageHeaderDigest.length != 32 || authenticatedDirectoryDigest.length != 32) {
        malformed();
      }
      ByteBuffer output = ByteBuffer.allocate(PAGE_RECORD_SIZE).order(ByteOrder.BIG_ENDIAN);
      output
          .put(pageIdentity.serialize())
          .putLong(bodyOffset)
          .putLong(bodyLength)
          .put(pageHeaderDigest)
          .put(authenticatedDirectoryDigest)
          .putLong(logicalStart)
          .putInt(logicalCount)
          .putInt(selectionFlags)
          .putLong(timeMin)
          .putLong(timeMax)
          .putInt(segmentCount);
      return output.array();
    }

    byte[] serializeCommitment() {
      ByteBuffer output =
          ByteBuffer.allocate(PAGE_RECORD_COMMITMENT_SIZE).order(ByteOrder.BIG_ENDIAN);
      output
          .put(pageIdentity.serialize())
          .putLong(bodyOffset)
          .putLong(bodyLength)
          .put(Arrays.copyOf(pageHeaderDigest, COMPACT_DIGEST_SIZE))
          .put(Arrays.copyOf(authenticatedDirectoryDigest, COMPACT_DIGEST_SIZE))
          .putLong(logicalStart)
          .putInt(logicalCount)
          .putInt(selectionFlags)
          .putLong(timeMin)
          .putLong(timeMax)
          .putInt(segmentCount);
      return output.array();
    }

    static PageRecord deserialize(ByteBuffer input) {
      return new PageRecord(
          PageIdentity.deserialize(input),
          input.getLong(),
          input.getLong(),
          readBytes(input, 32),
          readBytes(input, 32),
          input.getLong(),
          input.getInt(),
          input.getInt(),
          input.getLong(),
          input.getLong(),
          input.getInt());
    }

    public PageIdentity getPageIdentity() {
      return pageIdentity;
    }

    public long getBodyOffset() {
      return bodyOffset;
    }

    public long getBodyLength() {
      return bodyLength;
    }

    public byte[] getPageHeaderDigest() {
      return Arrays.copyOf(pageHeaderDigest, pageHeaderDigest.length);
    }

    public byte[] getAuthenticatedDirectoryDigest() {
      return Arrays.copyOf(authenticatedDirectoryDigest, authenticatedDirectoryDigest.length);
    }

    public long getLogicalStart() {
      return logicalStart;
    }

    public int getLogicalCount() {
      return logicalCount;
    }

    public int getSelectionFlags() {
      return selectionFlags;
    }

    public long getTimeMin() {
      return timeMin;
    }

    public long getTimeMax() {
      return timeMax;
    }

    public int getSegmentCount() {
      return segmentCount;
    }

    private static byte[] readBytes(ByteBuffer input, int length) {
      byte[] value = new byte[length];
      input.get(value);
      return value;
    }

    private static byte[] commitmentCopy(byte[] value) {
      if (value == null || (value.length != COMPACT_DIGEST_SIZE && value.length != 32)) {
        malformed();
      }
      return Arrays.copyOf(value, value.length);
    }
  }

  /**
   * Mutable construction helper; totals and the directory root are always computed, not trusted.
   */
  public static final class Builder {
    private final byte[] fileId;
    private final long fileEpoch;
    private final long externalGeneration;
    private final int generation;
    private final LeakageMode leakageMode;
    private byte[] cryptoHeaderDigest = new byte[32];
    private byte[] latestEpochRecordDigest = new byte[32];
    private byte[] previousManifestRoot = new byte[32];
    private long standardMetadataOffset;
    private long standardMetadataLength;
    private byte[] standardMetadataDigest = new byte[32];
    private long totalLogicalEnd;
    private int approvedFlags;
    private final List<PageRecord> pages = new ArrayList<>();

    private Builder(
        byte[] fileId,
        long fileEpoch,
        long externalGeneration,
        int generation,
        LeakageMode leakageMode) {
      this.fileId = fileId;
      this.fileEpoch = fileEpoch;
      this.externalGeneration = externalGeneration;
      this.generation = generation;
      this.leakageMode = leakageMode;
    }

    public Builder cryptoHeaderDigest(byte[] value) {
      cryptoHeaderDigest = value;
      return this;
    }

    public Builder latestEpochRecordDigest(byte[] value) {
      latestEpochRecordDigest = value;
      return this;
    }

    public Builder previousManifestRoot(byte[] value) {
      previousManifestRoot = value;
      return this;
    }

    public Builder standardMetadata(long offset, long length, byte[] digest) {
      standardMetadataOffset = offset;
      standardMetadataLength = length;
      standardMetadataDigest = digest;
      return this;
    }

    public Builder totalLogicalEnd(long value) {
      totalLogicalEnd = value;
      return this;
    }

    public Builder approvedFlags(int value) {
      approvedFlags = value;
      return this;
    }

    public Builder addPage(PageRecord page) {
      pages.add(page);
      return this;
    }

    public FileManifestV1 build() {
      return new FileManifestV1(this);
    }
  }
}
