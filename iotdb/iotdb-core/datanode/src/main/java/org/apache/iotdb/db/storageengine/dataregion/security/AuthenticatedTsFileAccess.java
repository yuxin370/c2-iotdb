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

import org.apache.iotdb.commons.utils.TestOnly;

import org.apache.tsfile.common.conf.TSFileConfig;
import org.apache.tsfile.encrypt.EncryptParameter;
import org.apache.tsfile.encrypt.segment.AuthenticatedModificationCodec;
import org.apache.tsfile.encrypt.segment.AuthenticatedQueryExecutionMode;
import org.apache.tsfile.encrypt.segment.AuthenticatedTsFileConfig;
import org.apache.tsfile.encrypt.segment.LeakageMode;
import org.apache.tsfile.encrypt.segment.SecureFormatError;
import org.apache.tsfile.encrypt.segment.SecureFormatException;
import org.apache.tsfile.encrypt.segment.SegmentLayoutMode;
import org.apache.tsfile.read.TsFileSequenceReader;
import org.apache.tsfile.write.writer.AuthenticatedTsFileRepair;
import org.apache.tsfile.write.writer.RestorableTsFileIOWriter;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import java.util.ServiceLoader;
import java.util.function.LongConsumer;

/** Narrow DataNode factory for authenticated readers and writers. */
public final class AuthenticatedTsFileAccess {

  public static final String PROVIDER_CLASS_PROPERTY =
      "iotdb.authenticated_tsfile.key_provider_class";
  public static final String MASTER_KEY_HEX_ENV = "IOTDB_AUTHENTICATED_TSFILE_MASTER_KEY_HEX";
  public static final String ENABLE_WRITES_ENV = "IOTDB_AUTHENTICATED_TSFILE_ENABLE_WRITES";

  private static final AuthenticatedTsFileKeyProvider DEFAULT_PROVIDER = loadProvider();
  private static volatile AuthenticatedTsFileKeyProvider provider = DEFAULT_PROVIDER;

  private AuthenticatedTsFileAccess() {}

  public static TsFileSequenceReader openReader(String file) throws IOException {
    return openReader(file, null, null);
  }

  public static TsFileSequenceReader openReader(
      String file, LongConsumer ioSizeRecorder, EncryptParameter firstEncryptParam)
      throws IOException {
    Optional<AuthenticatedTsFileConfig> secureConfig =
        provider.resolve(
            new File(file).toPath().toAbsolutePath(), AuthenticatedTsFileKeyProvider.Access.READ);
    return secureConfig.isPresent()
        ? new TsFileSequenceReader(file, ioSizeRecorder, firstEncryptParam, secureConfig.get())
        : new TsFileSequenceReader(file, ioSizeRecorder, firstEncryptParam);
  }

  public static RestorableTsFileIOWriter openRestorableWriter(
      File file, EncryptParameter firstEncryptParam) throws IOException {
    Optional<AuthenticatedTsFileConfig> secureConfig =
        provider.resolve(
            file.toPath().toAbsolutePath(), AuthenticatedTsFileKeyProvider.Access.WRITE_NEW);
    return secureConfig.isPresent()
        ? new RestorableTsFileIOWriter(file, secureConfig.get())
        : new RestorableTsFileIOWriter(file, firstEncryptParam);
  }

  @TestOnly
  static void setProviderForTest(AuthenticatedTsFileKeyProvider replacement) {
    provider = replacement == null ? DEFAULT_PROVIDER : replacement;
  }

  public static RestorableTsFileIOWriter recreateEmptyFileForWalReplay(File file)
      throws IOException {
    AuthenticatedTsFileConfig config =
        provider
            .resolve(
                file.toPath().toAbsolutePath(), AuthenticatedTsFileKeyProvider.Access.WRITE_NEW)
            .orElseThrow(() -> new SecureFormatException(SecureFormatError.KEY_UNAVAILABLE));
    return AuthenticatedTsFileRepair.recreateEmptyFileForWalReplay(file, config);
  }

  public static boolean hasAuthenticatedHeader(Path file) throws IOException {
    byte[] magic = TSFileConfig.MAGIC_STRING.getBytes(TSFileConfig.STRING_CHARSET);
    if (!Files.isRegularFile(file) || Files.size(file) < magic.length + Byte.BYTES) {
      return false;
    }
    byte[] header = new byte[magic.length + Byte.BYTES];
    try (InputStream input = Files.newInputStream(file)) {
      int offset = 0;
      while (offset < header.length) {
        int read = input.read(header, offset, header.length - offset);
        if (read < 0) {
          return false;
        }
        offset += read;
      }
    }
    return Arrays.equals(magic, Arrays.copyOf(header, magic.length))
        && header[magic.length] == TSFileConfig.VERSION_NUMBER_V5;
  }

  public static AuthenticatedModificationCodec openModificationCodec(Path file, boolean compaction)
      throws IOException {
    AuthenticatedTsFileConfig config =
        provider
            .resolve(file.toAbsolutePath(), AuthenticatedTsFileKeyProvider.Access.READ)
            .orElseThrow(() -> new SecureFormatException(SecureFormatError.KEY_UNAVAILABLE));
    return AuthenticatedModificationCodec.open(file, config, compaction);
  }

  private static AuthenticatedTsFileKeyProvider loadProvider() {
    String providerClass = System.getProperty(PROVIDER_CLASS_PROPERTY, "").trim();
    if (!providerClass.isEmpty()) {
      try {
        Object instance = Class.forName(providerClass).getDeclaredConstructor().newInstance();
        return (AuthenticatedTsFileKeyProvider) instance;
      } catch (ReflectiveOperationException | ClassCastException e) {
        throw new IllegalStateException("cannot initialize authenticated TsFile key provider", e);
      }
    }

    List<AuthenticatedTsFileKeyProvider> services = new ArrayList<>();
    ServiceLoader.load(AuthenticatedTsFileKeyProvider.class).forEach(services::add);
    if (services.size() > 1) {
      throw new IllegalStateException("multiple authenticated TsFile key providers are installed");
    }
    if (services.size() == 1) {
      return services.get(0);
    }

    String masterKeyHex = System.getenv(MASTER_KEY_HEX_ENV);
    return masterKeyHex == null || masterKeyHex.isBlank()
        ? (file, access) -> Optional.empty()
        : new EnvironmentKeyProvider(masterKeyHex);
  }

  private static final class EnvironmentKeyProvider implements AuthenticatedTsFileKeyProvider {
    private final AuthenticatedTsFileConfig config;
    private final boolean writesEnabled;

    private EnvironmentKeyProvider(String masterKeyHex) {
      byte[] masterKey;
      try {
        masterKey = HexFormat.of().parseHex(masterKeyHex.trim());
      } catch (IllegalArgumentException e) {
        throw new IllegalStateException(MASTER_KEY_HEX_ENV + " is not valid hexadecimal", e);
      }
      try {
        AuthenticatedTsFileConfig.Builder builder = AuthenticatedTsFileConfig.builder(masterKey);
        optionalEnvironment("IOTDB_AUTHENTICATED_TSFILE_KEY_ID").ifPresent(builder::keyId);
        optionalEnvironment("IOTDB_AUTHENTICATED_TSFILE_EXTERNAL_GENERATION")
            .map(Long::parseLong)
            .ifPresent(builder::externalGeneration);
        optionalEnvironment("IOTDB_AUTHENTICATED_TSFILE_FILE_EPOCH")
            .map(Long::parseLong)
            .ifPresent(builder::fileEpoch);
        optionalEnvironment("IOTDB_AUTHENTICATED_TSFILE_LEAKAGE_MODE")
            .map(value -> LeakageMode.valueOf(value.toUpperCase(java.util.Locale.ROOT)))
            .ifPresent(builder::leakageMode);
        optionalEnvironment("IOTDB_AUTHENTICATED_TSFILE_SEGMENT_LAYOUT")
            .map(value -> SegmentLayoutMode.valueOf(value.toUpperCase(java.util.Locale.ROOT)))
            .ifPresent(builder::segmentLayoutMode);
        optionalEnvironment("IOTDB_AUTHENTICATED_TSFILE_QUERY_MODE")
            .map(
                value ->
                    AuthenticatedQueryExecutionMode.valueOf(
                        value.toUpperCase(java.util.Locale.ROOT)))
            .ifPresent(builder::queryExecutionMode);
        config = builder.build();
        writesEnabled =
            optionalEnvironment(ENABLE_WRITES_ENV).map(Boolean::parseBoolean).orElse(false);
      } finally {
        java.util.Arrays.fill(masterKey, (byte) 0);
      }
    }

    @Override
    public Optional<AuthenticatedTsFileConfig> resolve(Path file, Access access)
        throws IOException {
      if (access == Access.WRITE_NEW) {
        return writesEnabled ? Optional.of(config) : Optional.empty();
      }
      return hasAuthenticatedHeader(file) ? Optional.of(config) : Optional.empty();
    }

    private static Optional<String> optionalEnvironment(String name) {
      String value = System.getenv(name);
      return value == null || value.isBlank() ? Optional.empty() : Optional.of(value.trim());
    }
  }
}
