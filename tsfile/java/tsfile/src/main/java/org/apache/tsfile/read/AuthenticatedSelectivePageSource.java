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

import org.apache.tsfile.encrypt.segment.AuthenticatedSegmentContainerCodec;
import org.apache.tsfile.encrypt.segment.AuthenticatedTsFileReaderSession;
import org.apache.tsfile.encrypt.segment.FileManifestV1;
import org.apache.tsfile.encrypt.segment.SecureFormatError;
import org.apache.tsfile.encrypt.segment.SecureFormatException;
import org.apache.tsfile.encrypt.segment.SegmentHashes;
import org.apache.tsfile.file.header.ChunkHeader;
import org.apache.tsfile.file.metadata.ChunkMetadata;
import org.apache.tsfile.read.telemetry.QueryExecutionTelemetry;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.NavigableMap;
import java.util.TreeMap;
import java.util.function.Predicate;

/**
 * Manifest-first physical page source for authenticated selective queries.
 *
 * <p>The source deliberately lives outside {@link TsFileSequenceReader}: the official reader only
 * exposes narrow primitives for exact reads and chunk-header decoding, while secure-format page
 * discovery, directory-only authentication, and ciphertext-frame loading remain isolated here.
 */
final class AuthenticatedSelectivePageSource {

  private final TsFileSequenceReader reader;
  private final AuthenticatedTsFileReaderSession session;
  private final NavigableMap<Long, FileManifestV1.PageRecord> pagesByBodyOffset = new TreeMap<>();

  AuthenticatedSelectivePageSource(
      TsFileSequenceReader reader,
      AuthenticatedTsFileReaderSession session,
      FileManifestV1 manifest) {
    if (reader == null || session == null || manifest == null) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    this.reader = reader;
    this.session = session;
    for (FileManifestV1.PageRecord page : manifest.getPages()) {
      if (pagesByBodyOffset.put(page.getBodyOffset(), page) != null) {
        throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
      }
    }
  }

  /** Resolves candidate pages from authenticated metadata without reading any page body. */
  TsFileSequenceReader.StoredAuthenticatedChunk selectChunkPages(
      ChunkMetadata metadata, Predicate<FileManifestV1.PageRecord> pageSelector)
      throws IOException {
    return selectChunkPages(metadata, pageSelector, QueryExecutionTelemetry.NONE);
  }

  TsFileSequenceReader.StoredAuthenticatedChunk selectChunkPages(
      ChunkMetadata metadata,
      Predicate<FileManifestV1.PageRecord> pageSelector,
      QueryExecutionTelemetry queryTelemetry)
      throws IOException {
    if (metadata == null || pageSelector == null || queryTelemetry == null) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    ChunkHeader header = reader.readAuthenticatedChunkHeader(metadata.getOffsetOfChunkHeader());
    long chunkDataOffset = metadata.getOffsetOfChunkHeader() + header.getSerializedSize();
    long chunkDataEnd = Math.addExact(chunkDataOffset, header.getDataSize());
    if (header.getDataSize() == 0) {
      if (metadata.getStatistics() != null && metadata.getStatistics().getCount() == 0) {
        return new TsFileSequenceReader.StoredAuthenticatedChunk(header, Collections.emptyList());
      }
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }

    List<FileManifestV1.PageRecord> manifestPages = new ArrayList<>();
    for (FileManifestV1.PageRecord page :
        pagesByBodyOffset.subMap(chunkDataOffset, true, chunkDataEnd, false).values()) {
      long bodyEnd = Math.addExact(page.getBodyOffset(), page.getBodyLength());
      if (bodyEnd > chunkDataEnd) {
        throw new SecureFormatException(SecureFormatError.MANIFEST_INCOMPLETE);
      }
      manifestPages.add(page);
    }

    List<TsFileSequenceReader.StoredAuthenticatedPage> pages = new ArrayList<>();
    long previousBodyEnd = chunkDataOffset;
    for (FileManifestV1.PageRecord manifestPage : manifestPages) {
      if (manifestPage.getBodyOffset() < previousBodyEnd) {
        throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
      }
      if (pageSelector.test(manifestPage)) {
        pages.add(
            new TsFileSequenceReader.StoredAuthenticatedPage(
                null, manifestPage.getBodyOffset(), null, manifestPage, previousBodyEnd));
      }
      previousBodyEnd = Math.addExact(manifestPage.getBodyOffset(), manifestPage.getBodyLength());
    }
    queryTelemetry.recordPageSelection(manifestPages.size(), pages.size());
    return new TsFileSequenceReader.StoredAuthenticatedChunk(header, pages);
  }

  AuthenticatedTsFileReaderSession.SelectivePage open(
      TsFileSequenceReader.StoredAuthenticatedPage page) throws IOException {
    return open(page, QueryExecutionTelemetry.NONE);
  }

  AuthenticatedTsFileReaderSession.SelectivePage open(
      TsFileSequenceReader.StoredAuthenticatedPage page, QueryExecutionTelemetry queryTelemetry)
      throws IOException {
    if (queryTelemetry == null) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    TsFileSequenceReader.StoredAuthenticatedPage directoryPage =
        loadDirectory(page, queryTelemetry);
    long ciphertextAreaOffset =
        Math.addExact(directoryPage.bodyOffset, directoryPage.container.remaining());
    return session.openSelectivePage(
        directoryPage.container.duplicate(),
        directoryPage.manifestPage.getPageIdentity(),
        directoryPage.bodyOffset,
        directoryPage.manifestPage.getBodyLength(),
        directoryPage.exactHeader.duplicate(),
        (relativeOffset, length) -> {
          ByteBuffer frame =
              reader.readAuthenticatedExact(
                  Math.addExact(ciphertextAreaOffset, relativeOffset), length);
          reader.recordAuthenticatedSelectiveIo(length);
          return frame;
        },
        queryTelemetry);
  }

  FileManifestV1.PageRecord authenticatedPageAt(long bodyOffset) {
    FileManifestV1.PageRecord page = pagesByBodyOffset.get(bodyOffset);
    if (page == null) {
      throw new SecureFormatException(SecureFormatError.MANIFEST_INCOMPLETE);
    }
    reader.recordAuthenticatedPageBodyOpened(bodyOffset);
    return page;
  }

  private TsFileSequenceReader.StoredAuthenticatedPage loadDirectory(
      TsFileSequenceReader.StoredAuthenticatedPage page, QueryExecutionTelemetry queryTelemetry)
      throws IOException {
    if (page == null || page.manifestPage == null) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    if (page.container != null) {
      if (page.exactHeader == null) {
        throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
      }
      ByteBuffer container = page.container.duplicate();
      if (container.remaining() < AuthenticatedSegmentContainerCodec.HEADER_SIZE) {
        throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
      }
      ByteBuffer header = container.duplicate();
      header.limit(header.position() + AuthenticatedSegmentContainerCodec.HEADER_SIZE);
      int recordLength =
          AuthenticatedSegmentContainerCodec.authenticatedDirectoryRecordLength(header.slice());
      if (recordLength > container.remaining()) {
        throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
      }
      container.limit(container.position() + recordLength);
      return new TsFileSequenceReader.StoredAuthenticatedPage(
          container.slice().asReadOnlyBuffer(),
          page.bodyOffset,
          page.exactHeader,
          page.manifestPage,
          page.headerSearchStart);
    }
    if (page.headerSearchStart < 0) {
      throw new SecureFormatException(SecureFormatError.MANIFEST_INCOMPLETE);
    }
    ByteBuffer exactHeader = findCommittedPageHeader(page);
    long headerBytes = page.bodyOffset - page.headerSearchStart;
    reader.recordAuthenticatedSelectiveIo(headerBytes);
    queryTelemetry.recordBytesRead(headerBytes);
    ByteBuffer containerHeader =
        reader.readAuthenticatedExact(
            page.bodyOffset, AuthenticatedSegmentContainerCodec.HEADER_SIZE);
    int directoryRecordLength =
        AuthenticatedSegmentContainerCodec.authenticatedDirectoryRecordLength(containerHeader);
    if (Integer.toUnsignedLong(directoryRecordLength) > page.manifestPage.getBodyLength()) {
      throw new SecureFormatException(SecureFormatError.MALFORMED_SECURE_FORMAT);
    }
    ByteBuffer directoryRecord = ByteBuffer.allocate(directoryRecordLength);
    directoryRecord.put(containerHeader.duplicate());
    int directoryTailLength =
        directoryRecordLength - AuthenticatedSegmentContainerCodec.HEADER_SIZE;
    if (directoryTailLength > 0) {
      directoryRecord.put(
          reader.readAuthenticatedExact(
              page.bodyOffset + AuthenticatedSegmentContainerCodec.HEADER_SIZE,
              directoryTailLength));
    }
    directoryRecord.flip();
    reader.recordAuthenticatedSelectiveIo(directoryRecordLength);
    queryTelemetry.recordBytesRead(directoryRecordLength);
    return new TsFileSequenceReader.StoredAuthenticatedPage(
        directoryRecord.asReadOnlyBuffer(),
        page.bodyOffset,
        exactHeader,
        page.manifestPage,
        page.headerSearchStart);
  }

  private ByteBuffer findCommittedPageHeader(TsFileSequenceReader.StoredAuthenticatedPage page)
      throws IOException {
    int searchLength = Math.toIntExact(Math.subtractExact(page.bodyOffset, page.headerSearchStart));
    if (searchLength <= 0) {
      throw new SecureFormatException(SecureFormatError.MANIFEST_INCOMPLETE);
    }
    ByteBuffer candidates = reader.readAuthenticatedExact(page.headerSearchStart, searchLength);
    byte[] expectedDigest = page.manifestPage.getPageHeaderDigest();
    for (int start = 0; start < candidates.limit(); start++) {
      ByteBuffer candidate = candidates.asReadOnlyBuffer();
      candidate.position(start);
      candidate = candidate.slice().asReadOnlyBuffer();
      if (SegmentHashes.matches(expectedDigest, SegmentHashes.sha256(candidate.duplicate()))) {
        return candidate;
      }
    }
    throw new SecureFormatException(SecureFormatError.AUTHENTICATION_FAILED);
  }
}
