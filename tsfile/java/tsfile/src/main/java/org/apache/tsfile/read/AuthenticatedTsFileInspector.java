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

package org.apache.tsfile.read;

import org.apache.tsfile.common.conf.TSFileConfig;
import org.apache.tsfile.encrypt.segment.AuthenticatedFileManifest;
import org.apache.tsfile.encrypt.segment.AuthenticatedTsFileConfig;
import org.apache.tsfile.encrypt.segment.CryptoHeaderV1;
import org.apache.tsfile.encrypt.segment.EpochReservationV1;
import org.apache.tsfile.encrypt.segment.FileManifestV1;
import org.apache.tsfile.encrypt.segment.LeakageMode;

import java.io.File;
import java.io.IOException;

/** Strict, key-safe inspection of a completed CCDB-AS-1.0 TsFile. */
public final class AuthenticatedTsFileInspector {

  private AuthenticatedTsFileInspector() {}

  public static Report inspect(File file, AuthenticatedTsFileConfig config) throws IOException {
    if (file == null || config == null) {
      throw new IllegalArgumentException();
    }
    try (TsFileSequenceReader reader = new TsFileSequenceReader(file.getAbsolutePath(), config)) {
      AuthenticatedFileManifest authenticatedManifest = reader.getAuthenticatedFileManifest();
      FileManifestV1 manifest = authenticatedManifest.getManifest();
      CryptoHeaderV1 header = reader.getAuthenticatedCryptoHeader();
      EpochReservationV1 epoch = reader.getAuthenticatedEpochReservation();
      long verifiedPages = reader.verifyAllAuthenticatedPages();
      AuthenticatedNonceAudit nonceAudit = reader.auditAuthenticatedNonces();
      return new Report(
          reader.readVersionNumber(),
          reader.fileSize(),
          header,
          epoch,
          manifest,
          authenticatedManifest.getManifestRoot(),
          verifiedPages,
          nonceAudit);
    }
  }

  public enum RollbackProtection {
    EXTERNAL_GENERATION,
    FILE_INTERNAL_ONLY
  }

  /** Immutable report containing identities and counts, never key material or plaintext. */
  public static final class Report {
    private final byte fileVersion;
    private final long fileSize;
    private final byte[] fileId;
    private final long fileEpoch;
    private final byte[] keyId;
    private final int headerKeyEpoch;
    private final int dataKeyEpoch;
    private final int nonceDomain;
    private final int manifestGeneration;
    private final long externalGeneration;
    private final LeakageMode leakageMode;
    private final RollbackProtection rollbackProtection;
    private final long pageCount;
    private final long verifiedPageCount;
    private final long segmentCount;
    private final long totalLogicalEnd;
    private final long standardMetadataOffset;
    private final long standardMetadataLength;
    private final byte[] manifestRoot;
    private final byte[] previousManifestRoot;
    private final AuthenticatedNonceAudit nonceAudit;

    private Report(
        byte fileVersion,
        long fileSize,
        CryptoHeaderV1 header,
        EpochReservationV1 epoch,
        FileManifestV1 manifest,
        byte[] manifestRoot,
        long verifiedPageCount,
        AuthenticatedNonceAudit nonceAudit) {
      this.fileVersion = fileVersion;
      this.fileSize = fileSize;
      fileId = header.getFileId();
      fileEpoch = header.getFileEpoch();
      keyId = header.getKeyId();
      headerKeyEpoch = header.getHeaderKeyEpoch();
      dataKeyEpoch = epoch.getKeyEpoch();
      nonceDomain = epoch.getNonceDomain();
      manifestGeneration = manifest.getGeneration();
      externalGeneration = manifest.getExternalGeneration();
      leakageMode = manifest.getLeakageMode();
      rollbackProtection =
          externalGeneration == AuthenticatedTsFileConfig.EXTERNAL_GENERATION_UNAVAILABLE
              ? RollbackProtection.FILE_INTERNAL_ONLY
              : RollbackProtection.EXTERNAL_GENERATION;
      pageCount = manifest.getTotalPageCount();
      this.verifiedPageCount = verifiedPageCount;
      segmentCount = manifest.getTotalSegmentCount();
      totalLogicalEnd = manifest.getTotalLogicalEnd();
      standardMetadataOffset = manifest.getStandardMetadataOffset();
      standardMetadataLength = manifest.getStandardMetadataLength();
      this.manifestRoot = manifestRoot.clone();
      previousManifestRoot = manifest.getPreviousManifestRoot();
      this.nonceAudit = nonceAudit;
    }

    public byte getFileVersion() {
      return fileVersion;
    }

    public long getFileSize() {
      return fileSize;
    }

    public byte[] getFileId() {
      return fileId.clone();
    }

    public long getFileEpoch() {
      return fileEpoch;
    }

    public byte[] getKeyId() {
      return keyId.clone();
    }

    public int getHeaderKeyEpoch() {
      return headerKeyEpoch;
    }

    public int getDataKeyEpoch() {
      return dataKeyEpoch;
    }

    public int getNonceDomain() {
      return nonceDomain;
    }

    public int getManifestGeneration() {
      return manifestGeneration;
    }

    public long getExternalGeneration() {
      return externalGeneration;
    }

    public LeakageMode getLeakageMode() {
      return leakageMode;
    }

    public RollbackProtection getRollbackProtection() {
      return rollbackProtection;
    }

    public long getPageCount() {
      return pageCount;
    }

    public long getVerifiedPageCount() {
      return verifiedPageCount;
    }

    public long getSegmentCount() {
      return segmentCount;
    }

    public long getTotalLogicalEnd() {
      return totalLogicalEnd;
    }

    public long getStandardMetadataOffset() {
      return standardMetadataOffset;
    }

    public long getStandardMetadataLength() {
      return standardMetadataLength;
    }

    public byte[] getManifestRoot() {
      return manifestRoot.clone();
    }

    public byte[] getPreviousManifestRoot() {
      return previousManifestRoot.clone();
    }

    public AuthenticatedNonceAudit getNonceAudit() {
      return nonceAudit;
    }

    public boolean isCompleteAndVerified() {
      return fileVersion == TSFileConfig.VERSION_NUMBER_V5
          && pageCount == verifiedPageCount
          && nonceAudit.isUnique();
    }

    public String toJson() {
      return new StringBuilder(512)
          .append('{')
          .append("\"format\":\"CCDB-AS-1.0\"")
          .append(",\"fileVersion\":")
          .append(Byte.toUnsignedInt(fileVersion))
          .append(",\"fileSize\":")
          .append(fileSize)
          .append(",\"fileId\":\"")
          .append(hex(fileId))
          .append('"')
          .append(",\"fileEpoch\":")
          .append(fileEpoch)
          .append(",\"keyId\":\"")
          .append(hex(keyId))
          .append('"')
          .append(",\"headerKeyEpoch\":")
          .append(headerKeyEpoch)
          .append(",\"dataKeyEpoch\":")
          .append(dataKeyEpoch)
          .append(",\"nonceDomain\":")
          .append(Integer.toUnsignedLong(nonceDomain))
          .append(",\"manifestGeneration\":")
          .append(manifestGeneration)
          .append(",\"externalGeneration\":")
          .append(externalGeneration)
          .append(",\"leakageMode\":\"")
          .append(leakageMode)
          .append('"')
          .append(",\"rollbackProtection\":\"")
          .append(rollbackProtection)
          .append('"')
          .append(",\"pageCount\":")
          .append(pageCount)
          .append(",\"verifiedPageCount\":")
          .append(verifiedPageCount)
          .append(",\"segmentCount\":")
          .append(segmentCount)
          .append(",\"totalLogicalEnd\":")
          .append(totalLogicalEnd)
          .append(",\"standardMetadataOffset\":")
          .append(standardMetadataOffset)
          .append(",\"standardMetadataLength\":")
          .append(standardMetadataLength)
          .append(",\"manifestRoot\":\"")
          .append(hex(manifestRoot))
          .append('"')
          .append(",\"previousManifestRoot\":\"")
          .append(hex(previousManifestRoot))
          .append('"')
          .append(",\"nonceUseCount\":")
          .append(nonceAudit.getTotalUseCount())
          .append(",\"nonceDuplicateCount\":")
          .append(nonceAudit.getDuplicateCount())
          .append(",\"nonceUnique\":")
          .append(nonceAudit.isUnique())
          .append(",\"completeAndVerified\":")
          .append(isCompleteAndVerified())
          .append('}')
          .toString();
    }

    private static String hex(byte[] value) {
      char[] output = new char[value.length * 2];
      char[] alphabet = "0123456789abcdef".toCharArray();
      for (int i = 0; i < value.length; i++) {
        int octet = Byte.toUnsignedInt(value[i]);
        output[i * 2] = alphabet[octet >>> 4];
        output[i * 2 + 1] = alphabet[octet & 0x0F];
      }
      return new String(output);
    }
  }
}
