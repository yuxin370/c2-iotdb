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
package org.apache.tsfile.write.writer;

import org.apache.tsfile.common.conf.TSFileDescriptor;
import org.apache.tsfile.encrypt.EncryptParameter;
import org.apache.tsfile.encrypt.segment.AuthenticatedFileManifest;
import org.apache.tsfile.encrypt.segment.AuthenticatedTsFileConfig;
import org.apache.tsfile.encrypt.segment.CryptoHeaderV1;
import org.apache.tsfile.encrypt.segment.EpochReservationV1;
import org.apache.tsfile.exception.write.TsFileNotCompleteException;
import org.apache.tsfile.file.metadata.ChunkGroupMetadata;
import org.apache.tsfile.file.metadata.ChunkMetadata;
import org.apache.tsfile.file.metadata.IDeviceID;
import org.apache.tsfile.file.metadata.TsFileMetadata;
import org.apache.tsfile.fileSystem.FSFactoryProducer;
import org.apache.tsfile.i18n.Messages;
import org.apache.tsfile.read.TsFileSequenceReader;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.File;
import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.List;

/**
 * ForceAppendTsFileWriter opens a COMPLETE TsFile, reads and truncate its metadata to support
 * appending new data.
 */
public class ForceAppendTsFileWriter extends TsFileIOWriter {

  private long truncatePosition;
  private AuthenticatedTsFileConfig authenticatedConfig;
  private CryptoHeaderV1 authenticatedHeader;
  private EpochReservationV1 authenticatedEpoch;
  private AuthenticatedFileManifest authenticatedManifest;
  private boolean truncated;
  private File authenticatedTargetFile;
  private File authenticatedStagingFile;
  private boolean authenticatedCommitComplete;
  private static Logger logger = LoggerFactory.getLogger(ForceAppendTsFileWriter.class);

  public ForceAppendTsFileWriter(File file) throws IOException {
    this(
        file,
        new EncryptParameter(
            TSFileDescriptor.getInstance().getConfig().getEncryptType(),
            TSFileDescriptor.getInstance().getConfig().getEncryptKey()));
  }

  public ForceAppendTsFileWriter(File file, EncryptParameter param) throws IOException {
    if (logger.isDebugEnabled()) {
      logger.debug(Messages.get("log.write.writer_opened"), file.getName());
    }
    this.out = FSFactoryProducer.getFileOutputFactory().getTsFileOutput(file.getPath(), true);
    this.file = file;
    setEncryptParam(param);

    // file doesn't exist
    if (file.length() == 0 || !file.exists()) {
      throw new TsFileNotCompleteException(
          Messages.format("error.write.force_append_not_complete", file.getPath()));
    }

    try (TsFileSequenceReader reader =
        new TsFileSequenceReader(file.getAbsolutePath(), param, true)) {

      // this tsfile is not complete
      if (!reader.isComplete()) {
        throw new TsFileNotCompleteException(
            Messages.format("error.write.force_append_not_complete", file.getPath()));
      }
      TsFileMetadata tsFileMetadata = reader.readFileMetadata();
      restoreEncryptParam(
          reader.getEncryptParam(),
          tsFileMetadata.getEncryptLevel(),
          tsFileMetadata.getEncryptType(),
          tsFileMetadata.getSecondKey());
      // truncate metadata and marker
      truncatePosition = tsFileMetadata.getMetaOffset();

      canWrite = true;
      List<IDeviceID> devices = reader.getAllDevices();
      for (IDeviceID device : devices) {
        List<ChunkMetadata> chunkMetadataList = new ArrayList<>();
        reader.readChunkMetadataInDevice(device).values().forEach(chunkMetadataList::addAll);
        ChunkGroupMetadata chunkGroupMetadata = new ChunkGroupMetadata(device, chunkMetadataList);
        chunkGroupMetadataList.add(chunkGroupMetadata);
      }
    }
  }

  /** Opens a complete version-5 file and prepares a fresh authenticated append generation. */
  public ForceAppendTsFileWriter(File file, AuthenticatedTsFileConfig secureConfig)
      throws IOException {
    if (file == null || secureConfig == null) {
      throw new IllegalArgumentException("file and secureConfig must be non-null");
    }
    if (logger.isDebugEnabled()) {
      logger.debug(Messages.get("log.write.writer_opened"), file.getName());
    }
    authenticatedConfig = secureConfig;

    if (file.length() == 0 || !file.exists()) {
      throw new TsFileNotCompleteException(
          Messages.format("error.write.force_append_not_complete", file.getPath()));
    }

    try (TsFileSequenceReader reader =
        new TsFileSequenceReader(file.getAbsolutePath(), secureConfig)) {
      if (!reader.isComplete()) {
        throw new TsFileNotCompleteException(
            Messages.format("error.write.force_append_not_complete", file.getPath()));
      }
      TsFileMetadata tsFileMetadata = reader.readFileMetadata();
      authenticatedHeader = reader.getAuthenticatedCryptoHeader();
      authenticatedEpoch = reader.getAuthenticatedEpochReservation();
      authenticatedManifest = reader.getAuthenticatedFileManifest();
      truncatePosition = tsFileMetadata.getMetaOffset();
      restoreEncryptParam(
          new EncryptParameter("org.apache.tsfile.encrypt.UNENCRYPTED", null),
          0,
          "org.apache.tsfile.encrypt.UNENCRYPTED",
          null);

      canWrite = true;
      List<IDeviceID> devices = reader.getAllDevices();
      for (IDeviceID device : devices) {
        List<ChunkMetadata> chunkMetadataList = new ArrayList<>();
        reader.readChunkMetadataInDevice(device).values().forEach(chunkMetadataList::addAll);
        chunkGroupMetadataList.add(new ChunkGroupMetadata(device, chunkMetadataList));
      }
      authenticatedTargetFile = file.getAbsoluteFile();
      java.nio.file.Path parent = authenticatedTargetFile.toPath().getParent();
      authenticatedStagingFile =
          Files.createTempFile(parent, "." + file.getName() + ".authenticated-append-", ".tmp")
              .toFile();
      Files.copy(
          authenticatedTargetFile.toPath(),
          authenticatedStagingFile.toPath(),
          StandardCopyOption.REPLACE_EXISTING,
          StandardCopyOption.COPY_ATTRIBUTES);
      this.file = authenticatedStagingFile;
      this.out =
          FSFactoryProducer.getFileOutputFactory()
              .getTsFileOutput(authenticatedStagingFile.getPath(), true);
    } catch (IOException | RuntimeException t) {
      if (out != null) {
        out.close();
      }
      if (authenticatedStagingFile != null) {
        Files.deleteIfExists(authenticatedStagingFile.toPath());
      }
      throw t;
    }
  }

  public void doTruncate() throws IOException {
    if (truncated) {
      throw new IOException("force append has already been truncated and activated");
    }
    out.truncate(truncatePosition);
    truncated = true;
    if (authenticatedConfig != null) {
      resumeAuthenticatedSegments(
          authenticatedConfig, authenticatedHeader, authenticatedEpoch, authenticatedManifest);
    }
  }

  public long getTruncatePosition() {
    return truncatePosition;
  }

  @Override
  public void endFile() throws IOException {
    if (authenticatedTargetFile == null) {
      super.endFile();
      return;
    }
    if (!truncated) {
      throw new IOException("authenticated force append requires doTruncate before close");
    }
    super.endFile();
    AuthenticatedLifecycleTestFailpoint.hit(
        AuthenticatedLifecycleTestFailpoint.Point.BEFORE_ATOMIC_REPLACEMENT);
    try {
      Files.move(
          authenticatedStagingFile.toPath(),
          authenticatedTargetFile.toPath(),
          StandardCopyOption.ATOMIC_MOVE,
          StandardCopyOption.REPLACE_EXISTING);
    } catch (AtomicMoveNotSupportedException e) {
      throw new IOException("atomic authenticated append commit is not supported", e);
    }
    try (FileChannel directory =
        FileChannel.open(
            authenticatedTargetFile.toPath().toAbsolutePath().getParent(),
            StandardOpenOption.READ)) {
      directory.force(true);
    }
    AuthenticatedLifecycleTestFailpoint.hit(
        AuthenticatedLifecycleTestFailpoint.Point.AFTER_ATOMIC_REPLACEMENT);
    authenticatedCommitComplete = true;
    file = authenticatedTargetFile;
  }

  @Override
  public void close() throws IOException {
    try {
      super.close();
    } finally {
      if (authenticatedStagingFile != null && !authenticatedCommitComplete) {
        Files.deleteIfExists(authenticatedStagingFile.toPath());
      }
    }
  }
}
