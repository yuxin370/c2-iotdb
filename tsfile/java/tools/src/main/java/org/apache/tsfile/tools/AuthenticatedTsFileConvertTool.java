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

package org.apache.tsfile.tools;

import org.apache.tsfile.encrypt.segment.AuthenticatedTsFileConfig;
import org.apache.tsfile.encrypt.segment.LeakageMode;
import org.apache.tsfile.encrypt.segment.SecureFormatException;
import org.apache.tsfile.encrypt.segment.SegmentLayoutMode;
import org.apache.tsfile.write.writer.AuthenticatedTsFilePagePreservingConverter;
import org.apache.tsfile.write.writer.AuthenticatedTsFileSelectiveConverter;

import org.apache.commons.cli.CommandLine;
import org.apache.commons.cli.DefaultParser;
import org.apache.commons.cli.HelpFormatter;
import org.apache.commons.cli.Option;
import org.apache.commons.cli.Options;

import java.io.IOException;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.function.Function;
import java.util.stream.Stream;

/** Converts one TsFile or a complete directory tree to an authenticated encoded layout. */
public final class AuthenticatedTsFileConvertTool {

  private AuthenticatedTsFileConvertTool() {}

  public static void main(String[] args) {
    Options options = options();
    try {
      Summary summary = run(args, System::getenv);
      System.out.printf(
          Locale.ROOT,
          "layout=%s tsfiles=%d ignored_empty_files=%d source_bytes=%d target_bytes=%d%n",
          summary.layout,
          summary.fileCount,
          summary.ignoredEmptyFiles,
          summary.sourceBytes,
          summary.targetBytes);
    } catch (SecureFormatException e) {
      System.err.println(e.getError().name());
      System.exit(2);
    } catch (Exception e) {
      System.err.println(e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage());
      new HelpFormatter().printHelp("authenticated-tsfile-convert", options, true);
      System.exit(1);
    }
  }

  static Summary run(String[] args, Function<String, String> environment) throws Exception {
    CommandLine commandLine = new DefaultParser().parse(options(), args);
    Path input = Path.of(commandLine.getOptionValue("input")).toAbsolutePath().normalize();
    Path output = Path.of(commandLine.getOptionValue("output")).toAbsolutePath().normalize();
    Layout layout = Layout.parse(commandLine.getOptionValue("layout"));
    if (commandLine.hasOption("segment-logical-positions")) {
      int logicalPositions =
          Integer.parseInt(commandLine.getOptionValue("segment-logical-positions"));
      if (layout != Layout.SELECTIVE || logicalPositions <= 0) {
        throw new IllegalArgumentException(
            "segment-logical-positions requires SELECTIVE layout and a positive value");
      }
    }
    int threads = Integer.parseInt(commandLine.getOptionValue("threads", "4"));
    if (threads < 1 || threads > 64) {
      throw new IllegalArgumentException("threads must be in [1, 64]");
    }
    String keyEnvironment =
        commandLine.getOptionValue(
            "master-key-env", AuthenticatedTsFileToolSupport.DEFAULT_KEY_ENV);
    byte[] masterKey = AuthenticatedTsFileToolSupport.decodeHex(environment.apply(keyEnvironment));
    try {
      return convert(input, output, layout, threads, commandLine, masterKey);
    } finally {
      Arrays.fill(masterKey, (byte) 0);
    }
  }

  private static Summary convert(
      Path input,
      Path output,
      Layout layout,
      int threads,
      CommandLine commandLine,
      byte[] masterKey)
      throws Exception {
    if (!Files.exists(input) || Files.exists(output)) {
      throw new IllegalArgumentException("input must exist and output must be new");
    }
    SourceFiles sourceFiles = findSources(input, commandLine.hasOption("ignore-empty-files"));
    List<Path> sources = sourceFiles.convertible;
    if (sources.isEmpty()) {
      throw new IllegalArgumentException("input contains no TsFile");
    }
    Path outputParent = output.getParent();
    if (outputParent == null || !Files.isDirectory(outputParent)) {
      throw new IllegalArgumentException("output parent must exist");
    }
    boolean singleFile = Files.isRegularFile(input);
    Path staging =
        singleFile
            ? Files.createTempFile(outputParent, "." + output.getFileName() + "-", ".tmp")
            : Files.createTempDirectory(outputParent, "." + output.getFileName() + "-");
    Files.delete(staging);
    if (!singleFile) {
      Files.createDirectory(staging);
    }
    try {
      Summary summary =
          convertAll(input, staging, sources, layout, threads, commandLine, masterKey, singleFile);
      try {
        Files.move(staging, output, StandardCopyOption.ATOMIC_MOVE);
      } catch (AtomicMoveNotSupportedException e) {
        throw new IOException("atomic output publication is required", e);
      }
      staging = null;
      if (singleFile) {
        copySidecar(input, output, ".resource");
        copySidecar(input, output, ".mods");
      }
      return summary.withIgnoredEmptyFiles(sourceFiles.ignoredEmpty.size());
    } finally {
      if (staging != null) {
        deleteRecursively(staging);
      }
    }
  }

  private static Summary convertAll(
      Path input,
      Path staging,
      List<Path> sources,
      Layout layout,
      int threads,
      CommandLine commandLine,
      byte[] masterKey,
      boolean singleFile)
      throws IOException, InterruptedException, ExecutionException {
    ExecutorService executor = Executors.newFixedThreadPool(Math.min(threads, sources.size()));
    List<Callable<FileSummary>> tasks = new ArrayList<>(sources.size());
    for (Path source : sources) {
      Path target = singleFile ? staging : staging.resolve(input.relativize(source));
      tasks.add(
          () ->
              convertOne(
                  source,
                  target,
                  layout,
                  commandLine,
                  Arrays.copyOf(masterKey, masterKey.length),
                  !singleFile));
    }
    try {
      long sourceBytes = 0;
      long targetBytes = 0;
      List<Future<FileSummary>> futures = executor.invokeAll(tasks);
      for (Future<FileSummary> future : futures) {
        FileSummary summary = future.get();
        sourceBytes = Math.addExact(sourceBytes, summary.sourceBytes);
        targetBytes = Math.addExact(targetBytes, summary.targetBytes);
      }
      return new Summary(layout, sources.size(), sourceBytes, targetBytes);
    } finally {
      executor.shutdownNow();
    }
  }

  private static FileSummary convertOne(
      Path source,
      Path target,
      Layout layout,
      CommandLine commandLine,
      byte[] masterKey,
      boolean copySidecars)
      throws IOException {
    try {
      Path targetParent = target.getParent();
      if (targetParent != null) {
        Files.createDirectories(targetParent);
      }
      AuthenticatedTsFileConfig.Builder builder =
          AuthenticatedTsFileConfig.builder(masterKey)
              .segmentLayoutMode(layout.segmentLayoutMode)
              .leakageMode(
                  LeakageMode.valueOf(commandLine.getOptionValue("leakage-mode", "STRICT")));
      if (commandLine.hasOption("key-id")) {
        builder.keyId(commandLine.getOptionValue("key-id"));
      }
      if (commandLine.hasOption("external-generation")) {
        builder.externalGeneration(
            Long.parseLong(commandLine.getOptionValue("external-generation")));
      }
      if (commandLine.hasOption("segment-logical-positions")) {
        builder.segmentTargetLogicalPositions(
            Integer.parseInt(commandLine.getOptionValue("segment-logical-positions")));
      }
      try (AuthenticatedTsFileConfig config = builder.build()) {
        if (layout == Layout.PAGE_PRESERVING) {
          AuthenticatedTsFilePagePreservingConverter.convert(
              source.toFile(), target.toFile(), config);
        } else {
          AuthenticatedTsFileSelectiveConverter.convert(source.toFile(), target.toFile(), config);
        }
      }
      if (copySidecars) {
        copySidecar(source, target, ".resource");
        copySidecar(source, target, ".mods");
      }
      return new FileSummary(Files.size(source), Files.size(target));
    } catch (IOException | RuntimeException e) {
      throw new IOException("failed to convert " + source, e);
    } finally {
      Arrays.fill(masterKey, (byte) 0);
    }
  }

  private static void copySidecar(Path source, Path target, String suffix) throws IOException {
    Path sidecar = source.resolveSibling(source.getFileName() + suffix);
    if (Files.isRegularFile(sidecar)) {
      Files.copy(
          sidecar,
          target.resolveSibling(target.getFileName() + suffix),
          StandardCopyOption.COPY_ATTRIBUTES);
    }
  }

  private static SourceFiles findSources(Path input, boolean ignoreEmptyFiles) throws IOException {
    List<Path> candidates;
    if (Files.isRegularFile(input)) {
      candidates = input.getFileName().toString().endsWith(".tsfile") ? List.of(input) : List.of();
    } else {
      try (Stream<Path> paths = Files.walk(input)) {
        candidates =
            paths
                .filter(Files::isRegularFile)
                .filter(path -> path.getFileName().toString().endsWith(".tsfile"))
                .sorted(Comparator.comparing(Path::toString))
                .toList();
      }
    }
    List<Path> convertible = new ArrayList<>(candidates.size());
    List<Path> empty = new ArrayList<>();
    for (Path candidate : candidates) {
      if (Files.size(candidate) == 0) {
        empty.add(candidate);
      } else {
        convertible.add(candidate);
      }
    }
    if (!empty.isEmpty() && !ignoreEmptyFiles) {
      throw new IllegalArgumentException("empty TsFile: " + empty.get(0));
    }
    return new SourceFiles(convertible, empty);
  }

  private static void deleteRecursively(Path path) throws IOException {
    if (!Files.exists(path)) {
      return;
    }
    Files.walkFileTree(
        path,
        new SimpleFileVisitor<>() {
          @Override
          public FileVisitResult visitFile(Path file, BasicFileAttributes attributes)
              throws IOException {
            Files.delete(file);
            return FileVisitResult.CONTINUE;
          }

          @Override
          public FileVisitResult postVisitDirectory(Path directory, IOException failure)
              throws IOException {
            if (failure != null) {
              throw failure;
            }
            Files.delete(directory);
            return FileVisitResult.CONTINUE;
          }
        });
  }

  private static Options options() {
    Options options = new Options();
    options.addOption(
        Option.builder("i")
            .longOpt("input")
            .hasArg()
            .required()
            .desc("TsFile or corpus root")
            .build());
    options.addOption(
        Option.builder("o").longOpt("output").hasArg().required().desc("new output path").build());
    options.addOption(
        Option.builder()
            .longOpt("layout")
            .hasArg()
            .required()
            .desc("PAGE_PRESERVING or SELECTIVE")
            .build());
    options.addOption(Option.builder().longOpt("threads").hasArg().build());
    options.addOption(
        Option.builder()
            .longOpt("ignore-empty-files")
            .desc("explicitly omit zero-byte .tsfile placeholders")
            .build());
    options.addOption(Option.builder().longOpt("master-key-env").hasArg().build());
    options.addOption(Option.builder().longOpt("key-id").hasArg().build());
    options.addOption(Option.builder().longOpt("external-generation").hasArg().build());
    options.addOption(
        Option.builder()
            .longOpt("segment-logical-positions")
            .hasArg()
            .desc("positive writer-side logical-position cap per segment")
            .build());
    options.addOption(
        Option.builder().longOpt("leakage-mode").hasArg().desc("STRICT or PERFORMANCE").build());
    return options;
  }

  enum Layout {
    PAGE_PRESERVING(SegmentLayoutMode.FORCE_WHOLE_PAGE),
    SELECTIVE(SegmentLayoutMode.FORCE_SEGMENTED);

    private final SegmentLayoutMode segmentLayoutMode;

    Layout(SegmentLayoutMode segmentLayoutMode) {
      this.segmentLayoutMode = segmentLayoutMode;
    }

    private static Layout parse(String value) {
      try {
        return valueOf(value.toUpperCase(Locale.ROOT));
      } catch (IllegalArgumentException e) {
        throw new IllegalArgumentException("layout must be PAGE_PRESERVING or SELECTIVE", e);
      }
    }
  }

  static final class Summary {
    private final Layout layout;
    private final int fileCount;
    private final int ignoredEmptyFiles;
    private final long sourceBytes;
    private final long targetBytes;

    private Summary(Layout layout, int fileCount, long sourceBytes, long targetBytes) {
      this(layout, fileCount, 0, sourceBytes, targetBytes);
    }

    private Summary(
        Layout layout, int fileCount, int ignoredEmptyFiles, long sourceBytes, long targetBytes) {
      this.layout = layout;
      this.fileCount = fileCount;
      this.ignoredEmptyFiles = ignoredEmptyFiles;
      this.sourceBytes = sourceBytes;
      this.targetBytes = targetBytes;
    }

    private Summary withIgnoredEmptyFiles(int value) {
      return new Summary(layout, fileCount, value, sourceBytes, targetBytes);
    }
  }

  private static final class SourceFiles {
    private final List<Path> convertible;
    private final List<Path> ignoredEmpty;

    private SourceFiles(List<Path> convertible, List<Path> ignoredEmpty) {
      this.convertible = convertible;
      this.ignoredEmpty = ignoredEmpty;
    }
  }

  private static final class FileSummary {
    private final long sourceBytes;
    private final long targetBytes;

    private FileSummary(long sourceBytes, long targetBytes) {
      this.sourceBytes = sourceBytes;
      this.targetBytes = targetBytes;
    }
  }
}
