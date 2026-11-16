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

import org.apache.iotdb.commons.path.MeasurementPath;
import org.apache.iotdb.db.queryengine.execution.fragment.QueryContext;
import org.apache.iotdb.db.storageengine.dataregion.modification.ModificationFile;
import org.apache.iotdb.db.storageengine.dataregion.modification.TreeDeletionEntry;
import org.apache.iotdb.db.storageengine.dataregion.tsfile.TsFileResource;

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
import org.apache.tsfile.write.writer.AuthenticatedTsFileKeyRewrapper;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import java.io.File;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Optional;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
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
    Files.deleteIfExists(ModificationFile.getExclusiveMods(file).toPath());
    Files.deleteIfExists(ModificationFile.getCompactionMods(file).toPath());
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

  private void writeSecureFile(File target) throws Exception {
    try (TsFileWriter writer = new TsFileWriter(target, config)) {
      writer.registerTimeseries(
          new Path(DEVICE),
          new MeasurementSchema(
              "s1", TSDataType.INT32, TSEncoding.RLE, CompressionType.UNCOMPRESSED));
      TSRecord record = new TSRecord(DEVICE, 1);
      record.addTuple(new IntDataPoint("s1", 7));
      writer.writeRecord(record);
    }
  }

  private TreeDeletionEntry deletion(long start, long end) throws Exception {
    return new TreeDeletionEntry(new MeasurementPath("root.secure.d1.s1"), start, end);
  }

  @Test
  public void testAuthenticatedDeletionAppendReopenAndSnapshot() throws Exception {
    writeSecureFile(file);
    File mods = ModificationFile.getExclusiveMods(file);
    TreeDeletionEntry first = deletion(1, 2);
    TreeDeletionEntry second = deletion(3, 4);
    TsFileResource resource = new TsFileResource(file);
    try (ModificationFile log = resource.getModFileForWrite()) {
      assertEquals(mods, log.getFile());
      log.write(first);
      try (ModificationFile.ModIterator snapshot = log.new ModIterator(0)) {
        log.write(second);
        assertEquals(first, snapshot.next());
        assertFalse(snapshot.hasNext());
      }
    }
    try (ModificationFile log = new ModificationFile(mods, false)) {
      log.write(deletion(5, 6));
      assertEquals(Arrays.asList(first, second, deletion(5, 6)), log.getAllMods());
    }
  }

  @Test
  public void testDeletionTamperingReorderingAndIncompleteTailAbortQuery() throws Exception {
    writeSecureFile(file);
    File mods = ModificationFile.getExclusiveMods(file);
    try (ModificationFile log = new ModificationFile(mods, false)) {
      log.write(Arrays.asList(deletion(1, 2), deletion(3, 4)));
    }
    byte[] valid = Files.readAllBytes(mods.toPath());
    int firstEnd = 4 + 4 + ByteBuffer.wrap(valid).getInt(4) + 32;
    byte[] altered = valid.clone();
    altered[9] ^= 1;
    byte[] reordered = valid.clone();
    System.arraycopy(valid, firstEnd, reordered, 4, valid.length - firstEnd);
    System.arraycopy(valid, 4, reordered, 4 + valid.length - firstEnd, firstEnd - 4);
    for (byte[] invalid :
        Arrays.asList(altered, reordered, Arrays.copyOf(valid, valid.length - 1))) {
      Files.write(mods.toPath(), invalid);
      QueryContext query = new QueryContext(false, false);
      assertThrows(
          UncheckedIOException.class,
          () -> query.loadAllModificationsFromDisk(new TsFileResource(file)));
      try (ModificationFile log = new ModificationFile(mods, false)) {
        assertThrows(IOException.class, () -> log.write(deletion(5, 6)));
      }
    }
    // A previous complete prefix is a valid old state: no trusted rollback anchor is available.
    Files.write(mods.toPath(), Arrays.copyOf(valid, firstEnd));
    try (ModificationFile log = new ModificationFile(mods, false)) {
      assertEquals(Collections.singletonList(deletion(1, 2)), log.getAllMods());
    }
  }

  @Test
  public void testDeletionLogCannotBeMovedAcrossFileIdentitiesOrLogRoles() throws Exception {
    writeSecureFile(file);
    File mods = ModificationFile.getExclusiveMods(file);
    try (ModificationFile log = new ModificationFile(mods, false)) {
      log.write(deletion(1, 2));
    }
    byte[] valid = Files.readAllBytes(mods.toPath());
    File other = Files.createTempFile("secure-other-", ".tsfile").toFile();
    Files.delete(other.toPath());
    try {
      writeSecureFile(other);
      Files.write(ModificationFile.getExclusiveMods(other).toPath(), valid);
      try (ModificationFile log =
          new ModificationFile(ModificationFile.getExclusiveMods(other), false)) {
        assertThrows(UncheckedIOException.class, log::getAllMods);
      }
      Files.write(ModificationFile.getCompactionMods(file).toPath(), valid);
      assertThrows(
          UncheckedIOException.class, () -> ModificationFile.readAllCompactionModifications(file));
    } finally {
      Files.deleteIfExists(other.toPath());
      Files.deleteIfExists(ModificationFile.getExclusiveMods(other).toPath());
    }
  }

  @Test
  public void testAuthenticatedFileRejectsUnprotectedDeletionLog() throws Exception {
    writeSecureFile(file);
    File mods = ModificationFile.getExclusiveMods(file);
    try (java.io.OutputStream output = Files.newOutputStream(mods.toPath())) {
      deletion(1, 2).serialize(output);
    }
    assertThrows(
        UncheckedIOException.class,
        () ->
            new QueryContext(false, false).loadAllModificationsFromDisk(new TsFileResource(file)));
    Files.delete(mods.toPath());
    TsFileResource resource = new TsFileResource(file);
    resource.setSharedModFilePathFuture(
        java.util.concurrent.CompletableFuture.completedFuture("unprotected.mods2"));
    assertThrows(IllegalStateException.class, resource::getModEntryIterator);
  }

  @Test
  public void testDeletionLogSurvivesKeyRewrapping() throws Exception {
    writeSecureFile(file);
    File mods = ModificationFile.getExclusiveMods(file);
    try (ModificationFile log = new ModificationFile(mods, false)) {
      log.write(deletion(1, 2));
    }
    try (AuthenticatedTsFileConfig replacement =
        AuthenticatedTsFileConfig.builder(
                "replacement-deletion-log-key".getBytes(StandardCharsets.UTF_8))
            .build()) {
      AuthenticatedTsFileKeyRewrapper.rewrap(file, config, replacement);
      AuthenticatedTsFileAccess.setProviderForTest((path, access) -> Optional.of(replacement));
      try (ModificationFile log = new ModificationFile(mods, false)) {
        assertEquals(Collections.singletonList(deletion(1, 2)), log.getAllMods());
        log.write(deletion(3, 4));
        assertEquals(2, log.getAllMods().size());
      }
    }
  }

  @Test
  public void testAuthenticatedDeletionCompactionAllowsAppend() throws Exception {
    writeSecureFile(file);
    List<TreeDeletionEntry> entries = new ArrayList<>();
    for (int i = 0; i < 16000; i++) {
      entries.add(deletion(0, i));
    }
    try (ModificationFile log =
        new ModificationFile(ModificationFile.getExclusiveMods(file), false)) {
      log.write(entries);
      assertTrue(log.getFileLength() > 1024 * 1024);
      log.compact();
      assertEquals(Collections.singletonList(deletion(0, 15999)), log.getAllMods());
      log.write(deletion(20000, 20001));
      assertEquals(2, log.getAllMods().size());
    }
  }
}
