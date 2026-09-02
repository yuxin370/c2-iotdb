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
package org.apache.iotdb.db.storageengine.dataregion.security;

import org.apache.tsfile.common.conf.TSFileConfig;
import org.apache.tsfile.encrypt.EncryptParameter;
import org.apache.tsfile.encrypt.segment.AuthenticatedTsFileConfig;
import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.file.metadata.IDeviceID;
import org.apache.tsfile.file.metadata.enums.CompressionType;
import org.apache.tsfile.file.metadata.enums.TSEncoding;
import org.apache.tsfile.read.TsFileReader;
import org.apache.tsfile.read.TsFileSequenceReader;
import org.apache.tsfile.read.common.Path;
import org.apache.tsfile.read.expression.QueryExpression;
import org.apache.tsfile.read.query.dataset.QueryDataSet;
import org.apache.tsfile.write.TsFileWriter;
import org.apache.tsfile.write.record.TSRecord;
import org.apache.tsfile.write.record.datapoint.IntDataPoint;
import org.apache.tsfile.write.schema.MeasurementSchema;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Collections;
import java.util.Optional;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class AuthenticatedTsFileAccessTest {

  private static final IDeviceID DEVICE =
      IDeviceID.Factory.DEFAULT_FACTORY.create("root.secure.d1");
  private File file;
  private AuthenticatedTsFileConfig config;

  @Before
  public void setUp() throws Exception {
    file = Files.createTempFile("datanode-authenticated-access-", ".tsfile").toFile();
    Files.delete(file.toPath());
    config =
        AuthenticatedTsFileConfig.builder(
                "datanode-authenticated-test-key".getBytes(StandardCharsets.UTF_8))
            .build();
    AuthenticatedTsFileAccess.setProviderForTest((path, access) -> Optional.of(config));
  }

  @After
  public void tearDown() throws Exception {
    AuthenticatedTsFileAccess.setProviderForTest(null);
    config.close();
    Files.deleteIfExists(file.toPath());
  }

  @Test
  public void testNormalWriterAndReaderFactoriesUseAuthenticatedFormat() throws Exception {
    EncryptParameter unencrypted =
        new EncryptParameter("org.apache.tsfile.encrypt.UNENCRYPTED", null);
    try (TsFileWriter writer =
        new TsFileWriter(AuthenticatedTsFileAccess.openRestorableWriter(file, unencrypted))) {
      writer.registerTimeseries(
          new Path(DEVICE),
          new MeasurementSchema(
              "s1", TSDataType.INT32, TSEncoding.RLE, CompressionType.UNCOMPRESSED));
      TSRecord record = new TSRecord(DEVICE, 1);
      record.addTuple(new IntDataPoint("s1", 7));
      writer.writeRecord(record);
    }

    assertTrue(AuthenticatedTsFileAccess.hasAuthenticatedHeader(file.toPath()));

    try (TsFileSequenceReader sequenceReader =
            AuthenticatedTsFileAccess.openReader(file.getAbsolutePath(), null, unencrypted);
        TsFileReader reader = new TsFileReader(sequenceReader)) {
      assertTrue(sequenceReader.isAuthenticatedSegmentsEnabled());
      QueryDataSet result =
          reader.query(
              QueryExpression.create(
                  Collections.singletonList(new Path(DEVICE, "s1", true)), null));
      assertTrue(result.hasNext());
      assertEquals(7, result.next().getFields().get(0).getIntV());
      assertFalse(result.hasNext());
    }
  }

  @Test
  public void testSimpleReaderFactoryUsesAuthenticatedFormat() throws Exception {
    EncryptParameter unencrypted =
        new EncryptParameter("org.apache.tsfile.encrypt.UNENCRYPTED", null);
    try (TsFileWriter writer =
        new TsFileWriter(AuthenticatedTsFileAccess.openRestorableWriter(file, unencrypted))) {
      writer.registerTimeseries(
          new Path(DEVICE),
          new MeasurementSchema(
              "s1", TSDataType.INT32, TSEncoding.RLE, CompressionType.UNCOMPRESSED));
      TSRecord record = new TSRecord(DEVICE, 1);
      record.addTuple(new IntDataPoint("s1", 7));
      writer.writeRecord(record);
    }

    try (TsFileSequenceReader reader =
        AuthenticatedTsFileAccess.openReader(file.getAbsolutePath())) {
      assertTrue(reader.isAuthenticatedSegmentsEnabled());
      assertTrue(reader.getAllTimeseriesMetadata(true).containsKey(DEVICE));
    }
  }

  @Test
  public void testHeaderDetectionDoesNotCaptureOrdinaryTsFile() throws Exception {
    byte[] magic = TSFileConfig.MAGIC_STRING.getBytes(TSFileConfig.STRING_CHARSET);
    byte[] header = java.util.Arrays.copyOf(magic, magic.length + Byte.BYTES);
    header[magic.length] = TSFileConfig.VERSION_NUMBER;
    Files.write(file.toPath(), header);

    assertFalse(AuthenticatedTsFileAccess.hasAuthenticatedHeader(file.toPath()));
  }
}
