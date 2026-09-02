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
import org.apache.tsfile.file.header.PageHeader;
import org.apache.tsfile.file.metadata.enums.CompressionType;
import org.apache.tsfile.read.telemetry.QueryExecutionTelemetry;

import org.junit.Assert;
import org.junit.Test;

import java.nio.ByteBuffer;
import java.util.concurrent.atomic.AtomicInteger;

public class LazyLoadPageDataTest {

  @Test
  public void testPreloadRecordsEagerDecompressionExactlyOnce() throws Exception {
    byte[] bytes = {1, 2, 3, 4};
    AtomicInteger eager = new AtomicInteger();
    AtomicInteger late = new AtomicInteger();
    QueryExecutionTelemetry telemetry =
        new QueryExecutionTelemetry() {
          @Override
          public void recordOuterDecompression(
              long compressedBytes, long decompressedBytes, long elapsedNanos, boolean eagerMode) {
            (eagerMode ? eager : late).incrementAndGet();
          }
        };
    LazyLoadPageData pageData =
        new LazyLoadPageData(
            bytes,
            0,
            IUnCompressor.getUnCompressor(CompressionType.UNCOMPRESSED),
            new EncryptParameter("UNENCRYPTED", null),
            telemetry);
    PageHeader header = new PageHeader(bytes.length, bytes.length, null);

    pageData.preload(header);
    ByteBuffer result = pageData.uncompressPageData(header);

    Assert.assertArrayEquals(bytes, result.array());
    Assert.assertEquals(1, eager.get());
    Assert.assertEquals(0, late.get());
  }

  @Test
  public void testOrdinaryFirstAccessRecordsLateDecompression() throws Exception {
    byte[] bytes = {5, 6, 7};
    AtomicInteger late = new AtomicInteger();
    LazyLoadPageData pageData =
        new LazyLoadPageData(
            bytes,
            0,
            IUnCompressor.getUnCompressor(CompressionType.UNCOMPRESSED),
            new EncryptParameter("UNENCRYPTED", null),
            new QueryExecutionTelemetry() {
              @Override
              public void recordOuterDecompression(
                  long compressedBytes,
                  long decompressedBytes,
                  long elapsedNanos,
                  boolean eagerMode) {
                if (!eagerMode) {
                  late.incrementAndGet();
                }
              }
            });

    Assert.assertArrayEquals(
        bytes,
        pageData.uncompressPageData(new PageHeader(bytes.length, bytes.length, null)).array());
    Assert.assertEquals(1, late.get());
  }
}
