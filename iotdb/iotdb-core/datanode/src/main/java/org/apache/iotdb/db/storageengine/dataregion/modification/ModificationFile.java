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

package org.apache.iotdb.db.storageengine.dataregion.modification;

import org.apache.iotdb.commons.conf.IoTDBConstant;
import org.apache.iotdb.commons.path.PartialPath;
import org.apache.iotdb.commons.utils.FileUtils;
import org.apache.iotdb.db.i18n.StorageEngineMessages;
import org.apache.iotdb.db.service.metrics.FileMetrics;
import org.apache.iotdb.db.storageengine.dataregion.modification.v1.Deletion;
import org.apache.iotdb.db.storageengine.dataregion.modification.v1.Modification;
import org.apache.iotdb.db.storageengine.dataregion.modification.v1.ModificationFileV1;
import org.apache.iotdb.db.storageengine.dataregion.security.AuthenticatedTsFileAccess;
import org.apache.iotdb.db.storageengine.dataregion.tsfile.TsFileResource;

import org.apache.tsfile.encrypt.segment.AuthenticatedModificationCodec;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Map.Entry;
import java.util.NoSuchElementException;
import java.util.Set;
import java.util.concurrent.locks.ReentrantReadWriteLock;
import java.util.stream.Collectors;

import static java.nio.file.StandardOpenOption.APPEND;
import static java.nio.file.StandardOpenOption.CREATE;
import static org.apache.iotdb.db.utils.ModificationUtils.sortAndMerge;
import static org.apache.tsfile.common.constant.TsFileConstant.TSFILE_SUFFIX;

public class ModificationFile implements AutoCloseable {

  public static final String FILE_SUFFIX = ".mods2";
  public static final String COMPACTION_FILE_SUFFIX = ".compaction.mods2";
  public static final String COMPACT_SUFFIX = ".settle";
  private static final Logger LOGGER = LoggerFactory.getLogger(ModificationFile.class);

  private final File file;
  private File ownerFile;
  private FileChannel channel;
  private Boolean authenticated;
  private AuthenticatedModificationCodec modificationCodec;
  private AuthenticatedModificationCodec.Chain appendChain;
  private OutputStream fileOutputStream;
  private final ReentrantReadWriteLock lock = new ReentrantReadWriteLock();

  private static final long COMPACT_THRESHOLD = 1024 * 1024L;
  private boolean hasCompacted = false;
  private boolean fileExists = false;
  private final boolean updateMetrics;
  private boolean removed = false;

  private Set<ModificationFile> cascadeFiles = null;

  public ModificationFile(String filePath, boolean updateModMetrics) {
    this(new File(filePath), updateModMetrics);
  }

  public ModificationFile(File file, boolean updateModMetrics) {
    this.file = file;
    String path = file.getPath();
    if (path.endsWith(COMPACT_SUFFIX)) {
      path = path.substring(0, path.length() - COMPACT_SUFFIX.length());
    }
    String suffix = path.endsWith(COMPACTION_FILE_SUFFIX) ? COMPACTION_FILE_SUFFIX : FILE_SUFFIX;
    if (path.endsWith(TSFILE_SUFFIX + suffix)) {
      ownerFile = new File(path.substring(0, path.length() - suffix.length()));
    }
    fileExists = file.length() > 0;
    this.updateMetrics = updateModMetrics;
    if (fileExists) {
      updateModFileMetric(1, file.length());
    }
  }

  public boolean isAuthenticated() {
    if (authenticated == null) {
      if (ownerFile != null && !ownerFile.exists()) {
        return false;
      }
      try {
        authenticated =
            ownerFile != null
                && AuthenticatedTsFileAccess.hasAuthenticatedHeader(ownerFile.toPath());
      } catch (IOException e) {
        throw new UncheckedIOException(e);
      }
    }
    return authenticated;
  }

  private synchronized AuthenticatedModificationCodec codec() throws IOException {
    if (modificationCodec == null) {
      modificationCodec =
          AuthenticatedTsFileAccess.openModificationCodec(
              ownerFile.toPath(), file.getPath().contains(COMPACTION_FILE_SUFFIX));
    }
    return modificationCodec;
  }

  private int openOutput() throws IOException {
    if (fileOutputStream != null) {
      return 0;
    }
    boolean secure = isAuthenticated();
    boolean existed = Files.exists(file.toPath());
    if (secure) {
      appendChain = codec().newChain();
      if (existed) {
        try (InputStream input = new BufferedInputStream(Files.newInputStream(file.toPath()))) {
          appendChain.readHeader(input);
          while (appendChain.read(input) != null) {
            // Recover the last authenticated tag once when reopening the append stream.
          }
        }
      }
    }
    fileOutputStream =
        new BufferedOutputStream(Files.newOutputStream(file.toPath(), CREATE, APPEND));
    channel = FileChannel.open(file.toPath(), CREATE, APPEND);
    if (secure && !existed) {
      new DataOutputStream(fileOutputStream).writeInt(AuthenticatedModificationCodec.HEADER);
      fileOutputStream.flush();
      channel.force(true);
      forceDirectory();
      return Integer.BYTES;
    }
    return 0;
  }

  private long writeEntry(ModEntry entry) throws IOException {
    if (appendChain == null) {
      return entry.serialize(fileOutputStream);
    }
    ByteArrayOutputStream encoded = new ByteArrayOutputStream(entry.serializedSize());
    entry.serialize(encoded);
    return appendChain.write(fileOutputStream, encoded.toByteArray());
  }

  private void flushOutput() throws IOException {
    fileOutputStream.flush();
    if (appendChain != null) {
      channel.force(true);
    }
  }

  private void forceDirectory() throws IOException {
    try (FileChannel directory = FileChannel.open(file.toPath().toAbsolutePath().getParent())) {
      directory.force(true);
    }
  }

  public void writeLock() {
    this.lock.writeLock().lock();
  }

  public void writeUnlock() {
    this.lock.writeLock().unlock();
  }

  @SuppressWarnings("java:S2093") // cannot use try-with-resource, should not close here
  public void write(ModEntry entry) throws IOException {
    int updateFileNum = 0;
    lock.writeLock().lock();
    long size = 0;
    try {
      if (!removed) {
        size += openOutput();
        size += writeEntry(entry);
        flushOutput();
      }

      if (cascadeFiles != null) {
        for (ModificationFile cascadeFile : cascadeFiles) {
          cascadeFile.write(entry);
        }
      }
      if (!fileExists) {
        fileExists = true;
        updateFileNum = 1;
      }
    } finally {
      lock.writeLock().unlock();
    }
    updateModFileMetric(updateFileNum, size);
  }

  @SuppressWarnings("java:S2093") // cannot use try-with-resource, should not close here
  public void write(Collection<? extends ModEntry> entries) throws IOException {
    int updateFileNum = 0;
    lock.writeLock().lock();
    long size = 0;
    try {
      if (!removed) {
        size += openOutput();
        for (ModEntry entry : entries) {
          size += writeEntry(entry);
        }
        flushOutput();
      }

      if (cascadeFiles != null) {
        for (ModificationFile cascadeFile : cascadeFiles) {
          cascadeFile.write(entries);
        }
      }
      if (!fileExists) {
        updateFileNum = 1;
        fileExists = true;
      }
    } finally {
      lock.writeLock().unlock();
    }
    updateModFileMetric(updateFileNum, size);
  }

  private void updateModFileMetric(int num, long size) {
    if (!removed && updateMetrics) {
      FileMetrics.getInstance().increaseModFileNum(num);
      FileMetrics.getInstance().increaseModFileSize(size);
    }
  }

  public Iterator<ModEntry> getModIterator(long offset) throws IOException {
    return new ModIterator(offset);
  }

  public List<ModEntry> getAllMods() throws IOException {
    return getAllMods(0);
  }

  public List<ModEntry> getAllMods(long offset) throws IOException {
    List<ModEntry> allMods = new ArrayList<>();
    getModIterator(offset).forEachRemaining(allMods::add);
    return allMods;
  }

  @Override
  public void close() throws IOException {
    lock.writeLock().lock();

    try {
      if (modificationCodec != null) {
        modificationCodec.close();
        modificationCodec = null;
      }
      appendChain = null;
      if (fileOutputStream == null) {
        return;
      }

      fileOutputStream.close();
      fileOutputStream = null;
      channel.force(true);
      channel.close();
      channel = null;
    } finally {
      lock.writeLock().unlock();
    }
  }

  public File getFile() {
    return file;
  }

  public long getFileLength() {
    lock.readLock().lock();
    try {
      return file.length();
    } finally {
      lock.readLock().unlock();
    }
  }

  public static String composeFileName(long levelNum, long modFileNum) {
    return levelNum + "-" + modFileNum + FILE_SUFFIX;
  }

  public static long[] parseFileName(String name) {
    name = name.substring(0, name.lastIndexOf(ModificationFile.FILE_SUFFIX));
    String[] split = name.split("-");
    long levelNum = Long.parseLong(split[0]);
    long modNum = Long.parseLong(split[1]);
    return new long[] {levelNum, modNum};
  }

  public static List<ModEntry> readAllCompactionModifications(File tsfile) throws IOException {
    try (ModificationFile modificationFile =
        new ModificationFile(ModificationFile.getCompactionMods(tsfile), false)) {
      if (modificationFile.exists()) {
        return modificationFile.getAllMods();
      }
    }
    return Collections.emptyList();
  }

  public static List<ModEntry> readAllModifications(
      File tsfile, boolean readOldModFileIfNewModFileNotExists) throws IOException {
    try (ModificationFile modificationFile =
        new ModificationFile(ModificationFile.getExclusiveMods(tsfile), false)) {
      if (modificationFile.exists()) {
        return modificationFile.getAllMods();
      }
      if (modificationFile.isAuthenticated() && ModificationFileV1.getNormalMods(tsfile).exists()) {
        throw new IOException("Authenticated TsFile cannot use an unprotected deletion log");
      }
    }
    if (!readOldModFileIfNewModFileNotExists) {
      return Collections.emptyList();
    }
    List<ModEntry> result = new ArrayList<>();
    try (ModificationFileV1 modificationFileV1 =
        new ModificationFileV1(ModificationFileV1.getNormalMods(tsfile).getPath())) {
      if (!modificationFileV1.exists()) {
        return Collections.emptyList();
      }
      for (Modification modification : modificationFileV1.getModificationsIter()) {
        if (modification instanceof Deletion) {
          result.add(new TreeDeletionEntry((Deletion) modification));
        }
      }
    }
    return result;
  }

  public class ModIterator implements Iterator<ModEntry>, AutoCloseable {
    private InputStream inputStream;
    private ModEntry nextEntry;
    private AuthenticatedModificationCodec.Chain readChain;
    private long remaining;

    public ModIterator(long offset) throws IOException {
      lock.readLock().lock();
      try {
        if (!fileExists) {
          return;
        }
        boolean secure = isAuthenticated();
        if (secure && offset != 0) {
          throw new IOException("Authenticated deletion logs require the complete chain");
        }
        this.inputStream = new BufferedInputStream(Files.newInputStream(file.toPath()), 64 * 1024);
        remaining = file.length();
        if (secure) {
          readChain = codec().newChain();
          readChain.readHeader(inputStream);
          remaining -= Integer.BYTES;
        } else {
          long skipped = inputStream.skip(offset);
          if (skipped != offset) {
            throw new IOException("Incomplete deletion log offset: " + file);
          }
        }
      } catch (IOException | RuntimeException e) {
        close();
        throw e;
      } finally {
        lock.readLock().unlock();
      }
    }

    @Override
    public void close() {
      if (inputStream == null) {
        return;
      }

      try {
        inputStream.close();
      } catch (IOException e) {
        LOGGER.info(StorageEngineMessages.CANNOT_CLOSE_MOD_FILE_INPUT_STREAM, file, e);
      } finally {
        inputStream = null;
      }
    }

    @Override
    public boolean hasNext() {
      if (inputStream == null) {
        return false;
      }
      if (nextEntry == null) {
        try {
          if (readChain == null) {
            nextEntry = ModEntry.createFrom(inputStream);
          } else if (remaining == 0) {
            close();
          } else {
            byte[] payload = readChain.read(inputStream);
            if (payload == null) {
              throw new EOFException("Incomplete authenticated deletion log");
            }
            remaining -=
                Integer.BYTES + (long) payload.length + AuthenticatedModificationCodec.TAG_BYTES;
            if (remaining < 0) {
              throw new IOException("Deletion record exceeds query snapshot");
            }
            ByteArrayInputStream record = new ByteArrayInputStream(payload);
            nextEntry = ModEntry.createFrom(record);
            if (record.available() != 0) {
              throw new IOException("Trailing deletion record bytes");
            }
          }
        } catch (EOFException e) {
          close();
          if (readChain != null) {
            throw new UncheckedIOException(e);
          }
        } catch (IOException e) {
          close();
          throw new UncheckedIOException(e);
        } catch (RuntimeException e) {
          close();
          throw e;
        }
      }

      return nextEntry != null;
    }

    @Override
    public ModEntry next() {
      if (!hasNext()) {
        throw new NoSuchElementException();
      }
      ModEntry ret = nextEntry;
      nextEntry = null;
      return ret;
    }
  }

  public boolean exists() {
    return fileExists;
  }

  public void remove() throws IOException {
    lock.writeLock().lock();
    try {
      long sizeBeforeRemove = fileExists ? getFileLength() : 0;
      close();
      FileUtils.deleteFileOrDirectory(file);
      if (fileExists) {
        updateModFileMetric(-1, -sizeBeforeRemove);
      }
      fileExists = false;
      removed = true;
    } finally {
      lock.writeLock().unlock();
    }
  }

  public static ModificationFile getExclusiveMods(TsFileResource tsFileResource) {
    String tsFilePath = tsFileResource.getTsFilePath();
    File tsfile = tsFileResource.getTsFile();
    String tsFileName = tsfile.getName();
    int index = tsFileName.indexOf(IoTDBConstant.PATH_SEPARATOR);
    // replace the temp suffix with the final name
    if (index != -1) {
      String parent = tsfile.getParent();
      tsFilePath =
          (parent != null ? (parent + File.separator) : "")
              + tsFileName.substring(0, index)
              + TSFILE_SUFFIX;
    }
    ModificationFile result = new ModificationFile(tsFilePath + FILE_SUFFIX, true);
    result.ownerFile = tsfile;
    return result;
  }

  public static File getExclusiveMods(File tsFile) {
    return new File(tsFile.getPath() + FILE_SUFFIX);
  }

  public static ModificationFile getCompactionMods(TsFileResource tsFileResource) {
    ModificationFile result =
        new ModificationFile(
            new File(tsFileResource.getTsFilePath() + COMPACTION_FILE_SUFFIX), true);
    result.ownerFile = tsFileResource.getTsFile();
    return result;
  }

  public static File getCompactionMods(File tsFile) {
    return new File(tsFile.getPath() + COMPACTION_FILE_SUFFIX);
  }

  public void truncate(long size) throws IOException {
    lock.writeLock().lock();
    try {
      if (channel != null) {
        channel.truncate(size);
        if (appendChain != null) {
          close();
        }
      }
    } finally {
      lock.writeLock().unlock();
    }
  }

  @Override
  public String toString() {
    return "ModificationFile{" + "file=" + file + '}';
  }

  public void compact() throws IOException {
    lock.writeLock().lock();
    try {
      long originFileSize = getFileLength();
      if (originFileSize > COMPACT_THRESHOLD && !hasCompacted) {
        File compactedFile = new File(getFile().getPath() + COMPACT_SUFFIX);
        try {
          Map<PartialPath, List<ModEntry>> pathModificationMap =
              getAllMods().stream().collect(Collectors.groupingBy(ModEntry::keyOfPatternTree));
          try (ModificationFile compactedModificationFile =
              new ModificationFile(compactedFile, false)) {
            compactedModificationFile.ownerFile = ownerFile;
            Set<Entry<PartialPath, List<ModEntry>>> modificationsEntrySet =
                pathModificationMap.entrySet();
            for (Map.Entry<PartialPath, List<ModEntry>> modificationEntry : modificationsEntrySet) {
              List<ModEntry> settledModifications = sortAndMerge(modificationEntry.getValue());
              compactedModificationFile.write(settledModifications);
            }
          } catch (IOException e) {
            LOGGER.error(StorageEngineMessages.COMPACT_MODS_FILE_EXCEPTION, file, e);
            throw e;
          }
          long compactedFileSize = compactedFile.length();
          close();
          Files.move(
              compactedFile.toPath(),
              file.toPath(),
              StandardCopyOption.REPLACE_EXISTING,
              StandardCopyOption.ATOMIC_MOVE);
          if (isAuthenticated()) {
            forceDirectory();
          }
          if (updateMetrics) {
            FileMetrics.getInstance().increaseModFileSize(compactedFileSize - originFileSize);
          }
          fileExists = compactedFileSize > 0;
          LOGGER.info(StorageEngineMessages.SETTLE_SUCCESSFUL, file);
          if (getFileLength() > COMPACT_THRESHOLD) {
            LOGGER.warn(
                StorageEngineMessages
                    .STORAGE_LOG_AFTER_THE_MOD_FILE_IS_SETTLED_THE_FILE_SIZE_IS_STILL_GREATER_FA454979,
                originFileSize,
                getFileLength());
          }
        } catch (IOException e) {
          LOGGER.error(StorageEngineMessages.REMOVE_ORIGIN_OR_RENAME_MODS_ERROR, e);
          throw e;
        }
        hasCompacted = true;
      }
    } finally {
      lock.writeLock().unlock();
    }
  }

  public void setCascadeFile(Set<ModificationFile> cascadeFiles) {
    lock.writeLock().lock();
    try {
      this.cascadeFiles = cascadeFiles;
    } finally {
      lock.writeLock().unlock();
    }
  }
}
