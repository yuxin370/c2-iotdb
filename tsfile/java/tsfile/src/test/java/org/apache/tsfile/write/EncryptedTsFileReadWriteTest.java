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
package org.apache.tsfile.write;

import org.apache.tsfile.encrypt.AesGcmEnvelope;
import org.apache.tsfile.encrypt.EncryptParameter;
import org.apache.tsfile.encrypt.segment.PrototypeFormatGuard;
import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.exception.encrypt.EncryptException;
import org.apache.tsfile.exception.write.WriteProcessException;
import org.apache.tsfile.file.metadata.IDeviceID;
import org.apache.tsfile.file.metadata.enums.CompressionType;
import org.apache.tsfile.file.metadata.enums.TSEncoding;
import org.apache.tsfile.read.TsFileReader;
import org.apache.tsfile.read.TsFileSequenceReader;
import org.apache.tsfile.read.common.Path;
import org.apache.tsfile.read.expression.QueryExpression;
import org.apache.tsfile.read.query.dataset.QueryDataSet;
import org.apache.tsfile.write.record.TSRecord;
import org.apache.tsfile.write.record.datapoint.IntDataPoint;
import org.apache.tsfile.write.schema.MeasurementSchema;
import org.apache.tsfile.write.writer.ForceAppendTsFileWriter;

import org.junit.After;
import org.junit.AfterClass;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Test;

import java.io.File;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.Collections;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;

public class EncryptedTsFileReadWriteTest {

  private static final byte[] MASTER_KEY = "0123456789abcdef".getBytes(StandardCharsets.UTF_8);
  private static final EncryptParameter MASTER_PARAMETER =
      new EncryptParameter("AES_GCM", MASTER_KEY);
  private static final EncryptParameter UNENCRYPTED_PARAMETER =
      new EncryptParameter("UNENCRYPTED", null);
  private static final IDeviceID DEVICE =
      IDeviceID.Factory.DEFAULT_FACTORY.create("root.encrypted.device");
  private static String previousPrototypeMode;

  private File firstFile;
  private File secondFile;

  @BeforeClass
  public static void enablePrototypeMigrationMode() {
    previousPrototypeMode =
        System.setProperty(PrototypeFormatGuard.MIGRATION_PROPERTY, Boolean.TRUE.toString());
  }

  @AfterClass
  public static void restorePrototypeMigrationMode() {
    if (previousPrototypeMode == null) {
      System.clearProperty(PrototypeFormatGuard.MIGRATION_PROPERTY);
    } else {
      System.setProperty(PrototypeFormatGuard.MIGRATION_PROPERTY, previousPrototypeMode);
    }
  }

  @Before
  public void setUp() throws IOException {
    firstFile = File.createTempFile("tsfile-aes-gcm-", ".tsfile");
    secondFile = File.createTempFile("tsfile-aes-gcm-", ".tsfile");
  }

  @After
  public void tearDown() throws IOException {
    Files.deleteIfExists(firstFile.toPath());
    Files.deleteIfExists(secondFile.toPath());
  }

  @Test
  public void testEncryptedRoundTripAndIndependentFileKeys() throws Exception {
    writeFile(firstFile);
    writeFile(secondFile);

    assertEquals(300, readAndValidate(firstFile, MASTER_PARAMETER));
    assertEquals(300, readAndValidate(secondFile, MASTER_PARAMETER));

    byte[] firstDataKey;
    byte[] secondDataKey;
    try (TsFileSequenceReader firstReader =
            new TsFileSequenceReader(firstFile.getAbsolutePath(), MASTER_PARAMETER);
        TsFileSequenceReader secondReader =
            new TsFileSequenceReader(secondFile.getAbsolutePath(), MASTER_PARAMETER)) {
      firstDataKey = firstReader.getEncryptParam().getKey();
      secondDataKey = secondReader.getEncryptParam().getKey();
    }
    assertEquals(16, firstDataKey.length);
    assertEquals(16, secondDataKey.length);
    assertFalse(Arrays.equals(firstDataKey, secondDataKey));
  }

  @Test
  public void testWrongMasterKeyAndTamperedPageAreRejected() throws Exception {
    writeFile(firstFile);
    EncryptParameter wrongMaster =
        new EncryptParameter("AES_GCM", "fedcba9876543210".getBytes(StandardCharsets.UTF_8));
    try (TsFileSequenceReader reader =
        new TsFileSequenceReader(firstFile.getAbsolutePath(), wrongMaster)) {
      assertThrows(EncryptException.class, reader::getEncryptParam);
    }

    tamperFirstAesGcmTag(firstFile);
    assertThrows(Exception.class, () -> readAndValidate(firstFile, MASTER_PARAMETER));
  }

  @Test
  public void testUnencryptedPageFormatRemainsReadable() throws Exception {
    writeFile(firstFile, UNENCRYPTED_PARAMETER);
    assertEquals(300, readAndValidate(firstFile, UNENCRYPTED_PARAMETER));
  }

  @Test
  public void testEncryptedAlignedUncompressedTs2DiffRoundTrip() throws Exception {
    try (TsFileWriter writer = new TsFileWriter(firstFile, MASTER_PARAMETER)) {
      writer.registerAlignedTimeseries(
          new Path(DEVICE),
          Collections.singletonList(
              new MeasurementSchema(
                  "temperature",
                  TSDataType.INT32,
                  TSEncoding.TS_2DIFF,
                  CompressionType.UNCOMPRESSED)));
      for (int i = 0; i < 300; i++) {
        TSRecord record = new TSRecord(DEVICE, i);
        record.addTuple(new IntDataPoint("temperature", i * 3));
        writer.writeRecord(record);
      }
    }
    assertEquals(300, readAndValidate(firstFile, MASTER_PARAMETER));
  }

  @Test
  public void testForceAppendReusesExistingFileKey() throws Exception {
    writeFile(firstFile);
    byte[] originalDataKey;
    try (TsFileSequenceReader reader =
        new TsFileSequenceReader(firstFile.getAbsolutePath(), MASTER_PARAMETER)) {
      originalDataKey = reader.getEncryptParam().getKey();
    }

    ForceAppendTsFileWriter appendWriter = new ForceAppendTsFileWriter(firstFile, MASTER_PARAMETER);
    appendWriter.doTruncate();
    try (TsFileWriter writer = new TsFileWriter(appendWriter, MASTER_PARAMETER)) {
      writer.registerTimeseries(
          new Path(DEVICE),
          new MeasurementSchema("temperature", TSDataType.INT32, TSEncoding.TS_2DIFF));
      TSRecord record = new TSRecord(DEVICE, 300);
      record.addTuple(new IntDataPoint("temperature", 900));
      writer.writeRecord(record);
    }

    assertEquals(301, readAndValidate(firstFile, MASTER_PARAMETER));
    try (TsFileSequenceReader reader =
        new TsFileSequenceReader(firstFile.getAbsolutePath(), MASTER_PARAMETER)) {
      assertArrayEquals(originalDataKey, reader.getEncryptParam().getKey());
    }
  }

  private static void writeFile(File file) throws IOException, WriteProcessException {
    writeFile(file, MASTER_PARAMETER);
  }

  private static void writeFile(File file, EncryptParameter encryptParameter)
      throws IOException, WriteProcessException {
    try (TsFileWriter writer = new TsFileWriter(file, encryptParameter)) {
      writer.registerTimeseries(
          new Path(DEVICE),
          new MeasurementSchema("temperature", TSDataType.INT32, TSEncoding.TS_2DIFF));
      for (int i = 0; i < 300; i++) {
        TSRecord record = new TSRecord(DEVICE, i);
        record.addTuple(new IntDataPoint("temperature", i * 3));
        writer.writeRecord(record);
      }
    }
  }

  private static int readAndValidate(File file, EncryptParameter masterParameter)
      throws IOException {
    try (TsFileSequenceReader sequenceReader =
            new TsFileSequenceReader(file.getAbsolutePath(), masterParameter);
        TsFileReader reader = new TsFileReader(sequenceReader)) {
      QueryDataSet dataSet =
          reader.query(
              QueryExpression.create(
                  Collections.singletonList(new Path(DEVICE, "temperature", true)), null));
      int rowCount = 0;
      while (dataSet.hasNext()) {
        assertEquals(rowCount * 3, dataSet.next().getFields().get(0).getIntV());
        rowCount++;
      }
      return rowCount;
    }
  }

  private static void tamperFirstAesGcmTag(File file) throws IOException {
    byte[] bytes = Files.readAllBytes(file.toPath());
    byte[] magic = {(byte) 0x41, (byte) 0x47, (byte) 0x43, (byte) 0x4D};
    for (int offset = 0; offset <= bytes.length - magic.length; offset++) {
      if (bytes[offset] == magic[0]
          && bytes[offset + 1] == magic[1]
          && bytes[offset + 2] == magic[2]
          && bytes[offset + 3] == magic[3]) {
        try {
          AesGcmEnvelope.Metadata metadata =
              AesGcmEnvelope.inspect(ByteBuffer.wrap(bytes, offset, bytes.length - offset));
          int tagByteOffset = offset + metadata.getSerializedSize() - 1;
          bytes[tagByteOffset] ^= 1;
          try (RandomAccessFile randomAccessFile = new RandomAccessFile(file, "rw")) {
            randomAccessFile.seek(tagByteOffset);
            randomAccessFile.write(bytes[tagByteOffset]);
          }
          return;
        } catch (EncryptException ignored) {
          // Continue scanning if random file data happens to match the four-byte magic.
        }
      }
    }
    throw new AssertionError("No AES-GCM page envelope found");
  }
}
