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

package org.apache.tsfile.read.reader.page;

import org.apache.tsfile.compress.IUnCompressor;
import org.apache.tsfile.encrypt.EncryptParameter;
import org.apache.tsfile.encrypt.EncryptUtils;
import org.apache.tsfile.encrypt.IDecryptor;
import org.apache.tsfile.encrypt.PageDataCrypto;
import org.apache.tsfile.file.header.PageHeader;
import org.apache.tsfile.i18n.Messages;
import org.apache.tsfile.read.telemetry.QueryExecutionTelemetry;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.Objects;

public class LazyLoadPageData {
  /** Reference to the data of original chunkDataBuffer. * */
  private final byte[] chunkData;

  private final int pageDataOffset;

  private final IUnCompressor unCompressor;

  private final EncryptParameter encryptParam;

  private IDecryptor decryptor;

  private final QueryExecutionTelemetry queryTelemetry;

  private ByteBuffer preloadedPageData;

  public LazyLoadPageData(byte[] data, int offset, IUnCompressor unCompressor) {
    this(
        data,
        offset,
        unCompressor,
        EncryptUtils.getEncryptParameter(),
        QueryExecutionTelemetry.NONE);
  }

  public LazyLoadPageData(
      byte[] data, int offset, IUnCompressor unCompressor, EncryptParameter encryptParam) {
    this(data, offset, unCompressor, encryptParam, QueryExecutionTelemetry.NONE);
  }

  public LazyLoadPageData(
      byte[] data,
      int offset,
      IUnCompressor unCompressor,
      EncryptParameter encryptParam,
      QueryExecutionTelemetry queryTelemetry) {
    this.chunkData = data;
    this.pageDataOffset = offset;
    this.unCompressor = unCompressor;
    this.encryptParam = encryptParam;
    this.queryTelemetry = Objects.requireNonNull(queryTelemetry, "queryTelemetry");
  }

  public ByteBuffer uncompressPageData(PageHeader pageHeader) throws IOException {
    if (preloadedPageData != null) {
      ByteBuffer result = preloadedPageData;
      preloadedPageData = null;
      return result;
    }
    return uncompressPageData(pageHeader, false);
  }

  /** Eagerly performs outer decompression while the page reader is being constructed. */
  public void preload(PageHeader pageHeader) throws IOException {
    if (preloadedPageData == null) {
      preloadedPageData = uncompressPageData(pageHeader, true);
    }
  }

  private ByteBuffer uncompressPageData(PageHeader pageHeader, boolean eager) throws IOException {
    byte[] uncompressedPageData = new byte[pageHeader.getUncompressedSize()];
    ByteBuffer decryptedPageData = PageDataCrypto.decrypt(pageData(pageHeader), getDecryptor());
    long startNanos = System.nanoTime();
    try {
      unCompressor.uncompress(
          decryptedPageData.array(),
          decryptedPageData.arrayOffset() + decryptedPageData.position(),
          decryptedPageData.remaining(),
          uncompressedPageData,
          0);
    } catch (Exception e) {
      throw new IOException(
          Messages.format(
              "error.read.uncompress_error_with_header",
              pageHeader.getUncompressedSize(),
              pageHeader.getCompressedSize(),
              pageHeader,
              e.getMessage()));
    } finally {
      queryTelemetry.recordOuterDecompression(
          pageHeader.getCompressedSize(),
          pageHeader.getUncompressedSize(),
          System.nanoTime() - startNanos,
          eager);
    }
    return ByteBuffer.wrap(uncompressedPageData);
  }

  private ByteBuffer pageData(PageHeader pageHeader) {
    return ByteBuffer.wrap(chunkData, pageDataOffset, pageHeader.getCompressedSize());
  }

  private IDecryptor getDecryptor() {
    if (decryptor == null) {
      decryptor = IDecryptor.getDecryptor(encryptParam);
    }
    return decryptor;
  }

  public IUnCompressor getUnCompressor() {
    return unCompressor;
  }
}
