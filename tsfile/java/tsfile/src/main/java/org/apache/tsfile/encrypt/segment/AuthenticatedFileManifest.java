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
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

/** Completed AMF1 whose AEAD, header binding and plaintext invariants have all passed. */
public final class AuthenticatedFileManifest {

  private final FileManifestV1 manifest;
  private final int keyEpoch;
  private final long nonceCounter;
  private final byte[] encoded;
  private final byte[] manifestRoot;
  private final Map<Long, FileManifestV1.PageRecord> pagesByBodyOffset;

  AuthenticatedFileManifest(
      FileManifestV1 manifest, int keyEpoch, long nonceCounter, byte[] encoded) {
    this.manifest = manifest;
    this.keyEpoch = keyEpoch;
    this.nonceCounter = nonceCounter;
    this.encoded = Arrays.copyOf(encoded, encoded.length);
    this.manifestRoot = SegmentHashes.sha256(ByteBuffer.wrap(this.encoded));
    Map<Long, FileManifestV1.PageRecord> indexedPages = new HashMap<>();
    for (FileManifestV1.PageRecord page : manifest.getPages()) {
      if (indexedPages.put(page.getBodyOffset(), page) != null) {
        throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
      }
    }
    pagesByBodyOffset = Collections.unmodifiableMap(indexedPages);
  }

  public FileManifestV1 getManifest() {
    return manifest;
  }

  public int getKeyEpoch() {
    return keyEpoch;
  }

  public long getNonceCounter() {
    return nonceCounter;
  }

  public ByteBuffer getEncoded() {
    return ByteBuffer.wrap(encoded).asReadOnlyBuffer();
  }

  public byte[] getManifestRoot() {
    return Arrays.copyOf(manifestRoot, manifestRoot.length);
  }

  public void verifyStandardMetadata(long offset, ByteBuffer exactMetadataBytes) {
    if (offset != manifest.getStandardMetadataOffset()
        || exactMetadataBytes.remaining() != manifest.getStandardMetadataLength()
        || !MessageDigest.isEqual(
            manifest.getStandardMetadataDigest(), SegmentHashes.sha256(exactMetadataBytes))) {
      throw new SecureFormatException(SecureFormatError.AUTHENTICATION_FAILED);
    }
  }

  public FileManifestV1.PageRecord verifyPage(
      PageIdentity identity,
      long bodyOffset,
      long bodyLength,
      ByteBuffer exactPageHeader,
      AuthenticatedSegmentContainer container) {
    if (identity == null || exactPageHeader == null || container == null) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    FileManifestV1.PageRecord page = pagesByBodyOffset.get(bodyOffset);
    if (page == null) {
      throw new SecureFormatException(SecureFormatError.MANIFEST_INCOMPLETE);
    }
    byte[] serializedIdentity = identity.serialize();
    if (!MessageDigest.isEqual(page.getPageIdentity().serialize(), serializedIdentity)
        || page.getBodyLength() != bodyLength
        || !SegmentHashes.matches(page.getPageHeaderDigest(), SegmentHashes.sha256(exactPageHeader))
        || !SegmentHashes.matches(
            page.getAuthenticatedDirectoryDigest(),
            SegmentHashes.sha256(container.getAuthenticatedDirectoryRecord()))
        || page.getSegmentCount() != container.getDirectory().getEntries().size()
        || !MessageDigest.isEqual(
            serializedIdentity, container.getDirectory().getPageIdentity().serialize())) {
      throw new SecureFormatException(SecureFormatError.AUTHENTICATION_FAILED);
    }
    return page;
  }
}
