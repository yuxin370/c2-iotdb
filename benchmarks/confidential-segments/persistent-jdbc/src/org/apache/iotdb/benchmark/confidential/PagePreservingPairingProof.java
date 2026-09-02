/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.apache.iotdb.benchmark.confidential;

import org.apache.tsfile.encrypt.segment.AuthenticatedTsFileConfig;
import org.apache.tsfile.encrypt.segment.SegmentLayoutMode;
import org.apache.tsfile.file.MetaMarker;
import org.apache.tsfile.file.header.ChunkHeader;
import org.apache.tsfile.file.header.PageHeader;
import org.apache.tsfile.file.metadata.ChunkMetadata;
import org.apache.tsfile.file.metadata.IChunkMetadata;
import org.apache.tsfile.file.metadata.IDeviceID;
import org.apache.tsfile.file.metadata.TimeseriesMetadata;
import org.apache.tsfile.read.AuthenticatedTsFileInspector;
import org.apache.tsfile.read.TsFileSequenceReader;
import org.apache.tsfile.read.common.Chunk;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.stream.Collectors;

/** Produces per-file evidence that authenticated files preserve the original encoded pages. */
public final class PagePreservingPairingProof {

  private static final Gson GSON = new GsonBuilder().setPrettyPrinting().create();

  private PagePreservingPairingProof() {}

  public static void main(String[] args) throws Exception {
    Arguments arguments = Arguments.parse(args);
    if (Files.exists(arguments.output)) {
      throw new IllegalArgumentException("Refusing to overwrite evidence: " + arguments.output);
    }
    byte[] masterKey = decodeMasterKey(arguments.masterKeyEnvironment);
    try (AuthenticatedTsFileConfig config =
        AuthenticatedTsFileConfig.builder(masterKey)
            .segmentLayoutMode(SegmentLayoutMode.FORCE_WHOLE_PAGE)
            .build()) {
      Evidence evidence = buildEvidence(arguments.plainRoot, arguments.secureRoot, config);
      Files.createDirectories(arguments.output.getParent());
      Files.writeString(
          arguments.output,
          GSON.toJson(evidence) + System.lineSeparator(),
          StandardCharsets.UTF_8);
      if (!"PASS".equals(evidence.status)) {
        throw new IllegalStateException("Page-preserving pairing proof failed: " + arguments.output);
      }
      System.out.printf(
          Locale.ROOT,
          "PAIRING_PROOF_PASS files=%d pages=%d chunks=%d points=%d output=%s%n",
          evidence.fileCount,
          evidence.totalPageCount,
          evidence.totalChunkCount,
          evidence.totalPointCount,
          arguments.output);
    } finally {
      Arrays.fill(masterKey, (byte) 0);
    }
  }

  private static Evidence buildEvidence(
      Path plainRoot, Path secureRoot, AuthenticatedTsFileConfig config) throws IOException {
    Map<String, Path> plainFiles = tsFiles(plainRoot);
    Map<String, Path> secureFiles = tsFiles(secureRoot);
    Set<String> allPaths = new TreeSet<>(plainFiles.keySet());
    allPaths.addAll(secureFiles.keySet());
    List<FileEvidence> files = new ArrayList<>();
    List<String> failures = new ArrayList<>();
    long totalPages = 0;
    long totalChunks = 0;
    long totalPoints = 0;
    long totalTimeseries = 0;
    for (String relative : allPaths) {
      Path plain = plainFiles.get(relative);
      Path secure = secureFiles.get(relative);
      if (plain == null || secure == null) {
        failures.add("missing-pair:" + relative);
        continue;
      }
      Inventory plainInventory = inventory(plain, null);
      Inventory secureInventory = inventory(secure, config);
      AuthenticatedTsFileInspector.Report secureReport =
          AuthenticatedTsFileInspector.inspect(secure.toFile(), config);
      Path plainResource = Path.of(plain + ".resource");
      Path secureResource = Path.of(secure + ".resource");
      String plainResourceHash = Files.isRegularFile(plainResource) ? sha256(plainResource) : null;
      String secureResourceHash = Files.isRegularFile(secureResource) ? sha256(secureResource) : null;
      boolean inventoryEqual = plainInventory.equals(secureInventory);
      boolean resourceEqual =
          plainResourceHash != null && plainResourceHash.equals(secureResourceHash);
      boolean pagePreserving =
          secureReport.isCompleteAndVerified()
              && secureReport.getPageCount() == plainInventory.pageCount
              && secureReport.getSegmentCount() == secureReport.getPageCount();
      boolean passed = inventoryEqual && resourceEqual && pagePreserving;
      if (!passed) {
        failures.add("pair-mismatch:" + relative);
      }
      files.add(
          new FileEvidence(
              relative,
              Files.size(plain),
              Files.size(secure),
              sha256(plain),
              sha256(secure),
              plainResourceHash,
              secureResourceHash,
              plainInventory,
              secureReport.getPageCount(),
              secureReport.getVerifiedPageCount(),
              secureReport.getSegmentCount(),
              secureReport.isCompleteAndVerified(),
              inventoryEqual,
              resourceEqual,
              pagePreserving,
              passed));
      totalPages = Math.addExact(totalPages, plainInventory.pageCount);
      totalChunks = Math.addExact(totalChunks, plainInventory.chunkCount);
      totalPoints = Math.addExact(totalPoints, plainInventory.pointCount);
      totalTimeseries = Math.addExact(totalTimeseries, plainInventory.timeseriesCount);
    }
    return new Evidence(
        "CCDB-PAGE-PRESERVING-PAIRING-1",
        failures.isEmpty() ? "PASS" : "FAIL",
        plainRoot.toString(),
        secureRoot.toString(),
        files.size(),
        totalTimeseries,
        totalChunks,
        totalPages,
        totalPoints,
        failures,
        files,
        false);
  }

  private static Map<String, Path> tsFiles(Path root) throws IOException {
    if (!Files.isDirectory(root)) {
      throw new IllegalArgumentException("Missing dataset root: " + root);
    }
    try (java.util.stream.Stream<Path> paths = Files.walk(root)) {
      return paths
          .filter(Files::isRegularFile)
          .filter(path -> path.getFileName().toString().endsWith(".tsfile"))
          .sorted()
          .collect(
              Collectors.toMap(
                  path -> root.relativize(path).toString().replace(java.io.File.separatorChar, '/'),
                  path -> path,
                  (left, right) -> {
                    throw new IllegalStateException("Duplicate relative TsFile");
                  },
                  LinkedHashMap::new));
    }
  }

  private static Inventory inventory(Path path, AuthenticatedTsFileConfig secureConfig)
      throws IOException {
    try (TsFileSequenceReader reader =
        secureConfig == null
            ? new TsFileSequenceReader(path.toString())
            : new TsFileSequenceReader(path.toString(), secureConfig)) {
      Map<IDeviceID, List<TimeseriesMetadata>> metadata = reader.getAllTimeseriesMetadata(true);
      long timeseriesCount = metadata.values().stream().mapToLong(List::size).sum();
      TreeMap<Long, ChunkRecord> chunks = new TreeMap<>();
      for (Map.Entry<IDeviceID, List<TimeseriesMetadata>> device : metadata.entrySet()) {
        List<TimeseriesMetadata> series = new ArrayList<>(device.getValue());
        series.sort(Comparator.comparing(TimeseriesMetadata::getMeasurementId));
        for (TimeseriesMetadata timeseries : series) {
          for (IChunkMetadata chunk : timeseries.getChunkMetadataList()) {
            if (!(chunk instanceof ChunkMetadata)) {
              throw new IOException("Unsupported chunk metadata: " + chunk.getClass().getName());
            }
            ChunkRecord previous =
                chunks.put(
                    chunk.getOffsetOfChunkHeader(),
                    new ChunkRecord(device.getKey().toString(), (ChunkMetadata) chunk));
            if (previous != null) {
              throw new IOException("Duplicate chunk offset in " + path);
            }
          }
        }
      }

      MessageDigest encodedDigest = sha256Digest();
      Set<String> encodings = new TreeSet<>();
      Set<String> compressionTypes = new TreeSet<>();
      long pageCount = 0;
      long pointCount = 0;
      for (ChunkRecord record : chunks.values()) {
        Chunk chunk = reader.readMemChunk(record.metadata);
        ChunkHeader header = chunk.getHeader();
        updateString(encodedDigest, record.device);
        updateString(encodedDigest, record.metadata.getMeasurementUid());
        updateString(encodedDigest, header.getDataType().name());
        updateString(encodedDigest, header.getEncodingType().name());
        updateString(encodedDigest, header.getCompressionType().name());
        updateLong(encodedDigest, record.metadata.getNumOfPoints());
        ByteBuffer encodedPages = chunk.getData().duplicate();
        encodedDigest.update(encodedPages.duplicate());
        pageCount = Math.addExact(pageCount, countPages(encodedPages, header, record.metadata));
        pointCount = Math.addExact(pointCount, record.metadata.getNumOfPoints());
        encodings.add(header.getEncodingType().name());
        compressionTypes.add(header.getCompressionType().name());
      }
      return new Inventory(
          timeseriesCount,
          chunks.size(),
          pageCount,
          pointCount,
          new ArrayList<>(encodings),
          new ArrayList<>(compressionTypes),
          hex(encodedDigest.digest()));
    }
  }

  private static int countPages(
      ByteBuffer data, ChunkHeader header, ChunkMetadata metadata) throws IOException {
    ByteBuffer input = data.duplicate();
    boolean singlePage =
        (header.getChunkType() & 0x3F) == MetaMarker.ONLY_ONE_PAGE_CHUNK_HEADER;
    int count = 0;
    while (input.hasRemaining()) {
      PageHeader page =
          singlePage
              ? PageHeader.deserializeFrom(input, metadata.getStatistics())
              : PageHeader.deserializeFrom(input, header.getDataType());
      if (page.getCompressedSize() < 0 || page.getCompressedSize() > input.remaining()) {
        throw new IOException("Malformed page size");
      }
      input.position(input.position() + page.getCompressedSize());
      count++;
    }
    if ((count == 0 && header.getDataSize() != 0) || (singlePage && count != 1)) {
      throw new IOException("Malformed page count");
    }
    return count;
  }

  private static byte[] decodeMasterKey(String environment) {
    String value = System.getenv(environment);
    if (value == null || value.isBlank()) {
      throw new IllegalArgumentException("Master key environment is unavailable: " + environment);
    }
    return HexFormat.of().parseHex(value.trim());
  }

  private static String sha256(Path path) throws IOException {
    MessageDigest digest = sha256Digest();
    try (java.io.InputStream source = Files.newInputStream(path)) {
      byte[] buffer = new byte[1024 * 1024];
      try {
        int length;
        while ((length = source.read(buffer)) >= 0) {
          digest.update(buffer, 0, length);
        }
      } finally {
        Arrays.fill(buffer, (byte) 0);
      }
    }
    return hex(digest.digest());
  }

  private static MessageDigest sha256Digest() {
    try {
      return MessageDigest.getInstance("SHA-256");
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }

  private static void updateString(MessageDigest digest, String value) {
    byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
    updateLong(digest, bytes.length);
    digest.update(bytes);
  }

  private static void updateLong(MessageDigest digest, long value) {
    digest.update(ByteBuffer.allocate(Long.BYTES).putLong(value).array());
  }

  private static String hex(byte[] bytes) {
    return HexFormat.of().formatHex(bytes);
  }

  private static final class Arguments {
    private final Path plainRoot;
    private final Path secureRoot;
    private final Path output;
    private final String masterKeyEnvironment;

    private Arguments(
        Path plainRoot, Path secureRoot, Path output, String masterKeyEnvironment) {
      this.plainRoot = plainRoot;
      this.secureRoot = secureRoot;
      this.output = output;
      this.masterKeyEnvironment = masterKeyEnvironment;
    }

    private static Arguments parse(String[] args) {
      Path plain = null;
      Path secure = null;
      Path output = null;
      String environment = "IOTDB_AUTHENTICATED_TSFILE_MASTER_KEY_HEX";
      for (int index = 0; index < args.length; index++) {
        switch (args[index]) {
          case "--plain-root":
            plain = Path.of(requireValue(args, ++index)).toAbsolutePath().normalize();
            break;
          case "--secure-root":
            secure = Path.of(requireValue(args, ++index)).toAbsolutePath().normalize();
            break;
          case "--output":
            output = Path.of(requireValue(args, ++index)).toAbsolutePath().normalize();
            break;
          case "--master-key-env":
            environment = requireValue(args, ++index);
            break;
          default:
            throw new IllegalArgumentException("Unknown argument: " + args[index]);
        }
      }
      if (plain == null || secure == null || output == null) {
        throw new IllegalArgumentException(
            "Required: --plain-root DIR --secure-root DIR --output FILE");
      }
      return new Arguments(plain, secure, output, environment);
    }

    private static String requireValue(String[] args, int index) {
      if (index >= args.length) {
        throw new IllegalArgumentException("Missing argument value");
      }
      return args[index];
    }
  }

  private static final class ChunkRecord {
    private final String device;
    private final ChunkMetadata metadata;

    private ChunkRecord(String device, ChunkMetadata metadata) {
      this.device = device;
      this.metadata = metadata;
    }
  }

  private static final class Inventory {
    private final long timeseriesCount;
    private final long chunkCount;
    private final long pageCount;
    private final long pointCount;
    private final List<String> encodings;
    private final List<String> compressionTypes;
    private final String encodedPageStreamSha256;

    private Inventory(
        long timeseriesCount,
        long chunkCount,
        long pageCount,
        long pointCount,
        List<String> encodings,
        List<String> compressionTypes,
        String encodedPageStreamSha256) {
      this.timeseriesCount = timeseriesCount;
      this.chunkCount = chunkCount;
      this.pageCount = pageCount;
      this.pointCount = pointCount;
      this.encodings = encodings;
      this.compressionTypes = compressionTypes;
      this.encodedPageStreamSha256 = encodedPageStreamSha256;
    }

    @Override
    public boolean equals(Object object) {
      if (!(object instanceof Inventory)) {
        return false;
      }
      Inventory that = (Inventory) object;
      return timeseriesCount == that.timeseriesCount
          && chunkCount == that.chunkCount
          && pageCount == that.pageCount
          && pointCount == that.pointCount
          && encodings.equals(that.encodings)
          && compressionTypes.equals(that.compressionTypes)
          && encodedPageStreamSha256.equals(that.encodedPageStreamSha256);
    }

    @Override
    public int hashCode() {
      return encodedPageStreamSha256.hashCode();
    }
  }

  private static final class FileEvidence {
    private final String relativePath;
    private final long plainBytes;
    private final long secureBytes;
    private final String plainSha256;
    private final String secureSha256;
    private final String plainResourceSha256;
    private final String secureResourceSha256;
    private final Inventory logicalInventory;
    private final long secureManifestPageCount;
    private final long secureVerifiedPageCount;
    private final long secureSegmentCount;
    private final boolean secureCompleteAndVerified;
    private final boolean inventoryEqual;
    private final boolean resourceEqual;
    private final boolean pagePreserving;
    private final boolean passed;

    private FileEvidence(
        String relativePath,
        long plainBytes,
        long secureBytes,
        String plainSha256,
        String secureSha256,
        String plainResourceSha256,
        String secureResourceSha256,
        Inventory logicalInventory,
        long secureManifestPageCount,
        long secureVerifiedPageCount,
        long secureSegmentCount,
        boolean secureCompleteAndVerified,
        boolean inventoryEqual,
        boolean resourceEqual,
        boolean pagePreserving,
        boolean passed) {
      this.relativePath = relativePath;
      this.plainBytes = plainBytes;
      this.secureBytes = secureBytes;
      this.plainSha256 = plainSha256;
      this.secureSha256 = secureSha256;
      this.plainResourceSha256 = plainResourceSha256;
      this.secureResourceSha256 = secureResourceSha256;
      this.logicalInventory = logicalInventory;
      this.secureManifestPageCount = secureManifestPageCount;
      this.secureVerifiedPageCount = secureVerifiedPageCount;
      this.secureSegmentCount = secureSegmentCount;
      this.secureCompleteAndVerified = secureCompleteAndVerified;
      this.inventoryEqual = inventoryEqual;
      this.resourceEqual = resourceEqual;
      this.pagePreserving = pagePreserving;
      this.passed = passed;
    }
  }

  private static final class Evidence {
    private final String schemaVersion;
    private final String status;
    private final String plainRoot;
    private final String secureRoot;
    private final int fileCount;
    private final long totalTimeseriesCount;
    private final long totalChunkCount;
    private final long totalPageCount;
    private final long totalPointCount;
    private final List<String> failures;
    private final List<FileEvidence> files;
    private final boolean keyMaterialIncluded;

    private Evidence(
        String schemaVersion,
        String status,
        String plainRoot,
        String secureRoot,
        int fileCount,
        long totalTimeseriesCount,
        long totalChunkCount,
        long totalPageCount,
        long totalPointCount,
        List<String> failures,
        List<FileEvidence> files,
        boolean keyMaterialIncluded) {
      this.schemaVersion = schemaVersion;
      this.status = status;
      this.plainRoot = plainRoot;
      this.secureRoot = secureRoot;
      this.fileCount = fileCount;
      this.totalTimeseriesCount = totalTimeseriesCount;
      this.totalChunkCount = totalChunkCount;
      this.totalPageCount = totalPageCount;
      this.totalPointCount = totalPointCount;
      this.failures = failures;
      this.files = files;
      this.keyMaterialIncluded = keyMaterialIncluded;
    }
  }
}
