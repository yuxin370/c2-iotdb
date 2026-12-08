// Benchmark-only adapter in the writer package to exercise the production adaptive converter.
package org.apache.tsfile.write.writer;

import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import org.apache.tsfile.common.conf.TSFileDescriptor;
import org.apache.tsfile.encrypt.segment.*;
import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.file.metadata.enums.CompressionType;
import org.apache.tsfile.file.metadata.enums.TSEncoding;
import org.apache.tsfile.read.*;
import org.apache.tsfile.read.expression.QueryExpression;
import org.apache.tsfile.utils.Binary;
import org.apache.tsfile.write.TsFileWriter;
import org.apache.tsfile.write.record.Tablet;
import org.apache.tsfile.write.schema.*;

public final class PaperFiles {
  static final long START = 1000000000003L;
  static final String DEVICE = "root.paper.d";
  static final int SHARD = 1_000_000;

  static AuthenticatedTsFileConfig config(String mode, String variable) {
    var key = HexFormat.of().parseHex(System.getenv(variable));
    var layout =
        mode.equals("Adaptive")
            ? SegmentLayoutMode.ADAPTIVE
            : mode.startsWith("Fixed")
                ? SegmentLayoutMode.FORCE_SEGMENTED
                : SegmentLayoutMode.FORCE_WHOLE_PAGE;
    return AuthenticatedTsFileConfig.builder(key)
        .segmentLayoutMode(layout)
        .segmentTargetLogicalPositions(
            mode.startsWith("Fixed") ? Integer.parseInt(mode.substring(5)) : 0)
        .build();
  }

  static void force(Path path) throws Exception {
    try (var file =
        FileChannel.open(
            path, Files.isDirectory(path) ? StandardOpenOption.READ : StandardOpenOption.WRITE)) {
      file.force(true);
    }
  }

  static TsFileWriter writer(Path file, AuthenticatedTsFileConfig protection) throws Exception {
    return protection == null
        ? new TsFileWriter(file.toFile())
        : new TsFileWriter(
            file.toFile(), new Schema(), TSFileDescriptor.getInstance().getConfig(), protection);
  }

  // Increasing, exactly representable FLOATs even beyond the consecutive-integer range.
  static float number(long index) {
    long n = Math.abs(index);
    float v =
        n <= (1 << 24)
            ? (float) n
            : Float.intBitsToFloat(
                Math.toIntExact(Float.floatToRawIntBits(1 << 24) + n - (1 << 24)));
    return index < 0 ? -v : v;
  }

  // Mirror the same transition pattern on both sides of the midpoint. This leaves the
  // extreme tails exactly symmetric, even where a FLOAT cannot represent a +10000 offset.
  // A triangular shift of the central, integer-valued ranks supplies the target mean.
  static final class Sensor {
    final int column, half, moves;
    final int[] prefix = new int[1000];
    final double radius, amplitude;
    int block = -1;

    Sensor(int column, int rows, int rate) {
      this.column = column;
      half = rows / 2;
      moves = 10 * (100 - rate);
      double ranks = (long) half * moves / 1000;
      radius = Math.min(ranks, 8_000_000);
      amplitude = 20_000 * ranks / radius;
    }

    float at(int row) {
      int distance = row < half ? half - 1 - row : row - half;
      int nextBlock = distance / 1000;
      if (nextBlock != block) {
        block = nextBlock;
        var random = new SplittableRandom(20261204L + 1_000_003L * column + block);
        int left = moves, rank = 0;
        for (int i = 0; i < 1000; i++) {
          if (random.nextInt(1000 - i) < left) {
            left--;
            rank++;
          }
          prefix[i] = rank;
        }
      }
      long rank = (long) block * moves + prefix[distance % 1000];
      double magnitude = 4.0 * number(rank);
      double shift = rank < radius ? Math.rint(amplitude * (1 - rank / radius)) : 0;
      return (float) ((row < half ? -magnitude : magnitude) + shift);
    }
  }

  static void verifyGenerated(
      Path root,
      int n,
      int rate,
      String kind,
      String codec,
      int parameter,
      AuthenticatedTsFileConfig cfg)
      throws Exception {
    boolean micro = kind.equals("encoding");
    int columns = micro ? 1 : kind.equals("scale-auth") ? 6 : 5;
    var paths = new ArrayList<org.apache.tsfile.read.common.Path>();
    var sensors = new Sensor[5];
    for (int c = 0; c < 5; c++) sensors[c] = new Sensor(c, n, rate);
    for (int c = 0; c < columns; c++)
      paths.add(
          new org.apache.tsfile.read.common.Path(
              DEVICE, codec.equals("dictionary") ? "label" : c == 5 ? "hit" : "v" + (c + 1), true));
    long[] repeated = new long[5], partial = new long[5];
    java.math.BigInteger[] sums = new java.math.BigInteger[5];
    Arrays.fill(sums, java.math.BigInteger.ZERO);
    float[] previous = new float[5];
    int row = 0;
    try (var files =
        Files.isDirectory(root) ? Files.list(root) : java.util.stream.Stream.of(root)) {
      for (var f : files.filter(p -> p.toString().endsWith(".tsfile")).sorted().toList()) {
        try (var r =
            new TsFileReader(
                cfg == null
                    ? new TsFileSequenceReader(f.toString())
                    : new TsFileSequenceReader(f.toString(), cfg))) {
          var rs = r.query(QueryExpression.create(paths, null));
          while (rs.hasNext()) {
            var record = rs.next();
            if (record.getTimestamp() != START + 1000L * row)
              throw new IllegalStateException("input timestamp " + row);
            for (int c = 0; c < columns; c++) {
              var v = record.getFields().get(c);
              if (v == null || v.getDataType() == null)
                throw new IllegalStateException("unexpected null");
              if (codec.equals("dictionary")) {
                if (!v.getStringValue().equals("w" + row % parameter))
                  throw new IllegalStateException("dictionary");
              } else if (micro && codec.equals("delta")) {
                if (v.getIntV() != row) throw new IllegalStateException("delta");
              } else {
                float actual = v.getFloatV();
                float expected =
                    micro
                        ? (row / parameter) % 10000
                        : c == 5 ? (row % 100 == 0 ? 1 : 0) : sensors[c].at(row);
                if (actual != expected)
                  throw new IllegalStateException("persisted value differs at " + row + "/" + c);
                if (!micro && c < 5) {
                  if (row > 0 && actual < previous[c])
                    throw new IllegalStateException("non-monotone series");
                  if (row > 0 && actual == previous[c]) repeated[c]++;
                  previous[c] = actual;
                  long value = (long) actual, next = partial[c] + value;
                  if (((partial[c] ^ next) & (value ^ next)) < 0) {
                    sums[c] = sums[c].add(java.math.BigInteger.valueOf(partial[c]));
                    next = value;
                  }
                  partial[c] = next;
                }
              }
            }
            row++;
          }
        }
      }
    }
    if (row != n) throw new IllegalStateException("missing rows");
    if (!micro)
      for (int c = 0; c < 5; c++) {
        double mean = sums[c].add(java.math.BigInteger.valueOf(partial[c])).doubleValue() / n;
        if (Math.abs(repeated[c] - expectedRepeats(n, rate)) > 2 || Math.abs(mean - 10000) > 10)
          throw new IllegalStateException("distribution mismatch " + mean);
        System.out.printf(Locale.ROOT, "SENSOR\t%d\t%d\t%d\t%.8f%n", c, repeated[c], n - 1, mean);
      }
  }

  static double expectedRepeats(int rows, int rate) {
    return (rows - 1L) * rate / 100.0;
  }

  static void generate(
      Path out,
      int rows,
      int rate,
      String kind,
      String codec,
      int parameter,
      String layout,
      AuthenticatedTsFileConfig protection)
      throws Exception {
    Files.createDirectories(out);
    boolean plain = layout.equals("Uncompressed");
    boolean labels = codec.equals("dictionary");
    boolean micro = kind.equals("encoding");
    var compression = plain ? CompressionType.UNCOMPRESSED : CompressionType.LZ4;
    var type =
        labels
            ? TSDataType.TEXT
            : codec.equals("delta") && micro ? TSDataType.INT32 : TSDataType.FLOAT;
    var encoding =
        plain
            ? TSEncoding.PLAIN
            : labels
                ? TSEncoding.DICTIONARY
                : codec.equals("delta") ? TSEncoding.TS_2DIFF : TSEncoding.RLE;
    var schema = new ArrayList<IMeasurementSchema>();
    for (int c = 0; c < (micro ? 1 : 5); c++) {
      schema.add(
          new MeasurementSchema(labels ? "label" : "v" + (c + 1), type, encoding, compression));
    }
    if (!micro && kind.equals("scale-auth"))
      schema.add(
          new MeasurementSchema(
              "hit", TSDataType.FLOAT, plain ? TSEncoding.PLAIN : TSEncoding.RLE, compression));
    var sensors = new Sensor[5];
    for (int c = 0; c < sensors.length; c++) sensors[c] = new Sensor(c, rows, rate);
    long[] repeats = new long[5];
    float[] last = new float[5];
    for (int base = 0; base < rows; base += SHARD) {
      Path file = out.resolve(String.format(Locale.ROOT, "%010d.tsfile", base));
      try (var w = writer(file, protection)) {
        w.registerAlignedTimeseries(DEVICE, schema);
        var batch = new Tablet(DEVICE, schema, 1000);
        for (int r = base; r < Math.min(rows, base + SHARD); r++) {
          int i = r % 1000;
          batch.getTimestamps()[i] = START + 1000L * r;
          if (labels)
            ((Binary[]) batch.getValues()[0])[i] =
                new Binary("w" + r % parameter, StandardCharsets.UTF_8);
          else if (micro && codec.equals("delta")) ((int[]) batch.getValues()[0])[i] = r;
          else if (micro) ((float[]) batch.getValues()[0])[i] = (r / parameter) % 10000;
          else {
            for (int c = 0; c < 5; c++) {
              float value = sensors[c].at(r);
              ((float[]) batch.getValues()[c])[i] = value;
              if (r > 0 && value == last[c]) repeats[c]++;
              last[c] = value;
            }
            if (schema.size() == 6) ((float[]) batch.getValues()[5])[i] = r % 100 == 0 ? 1 : 0;
          }
          if (i == 999 || r == rows - 1) {
            batch.setRowSize(i + 1);
            w.writeAligned(batch);
            batch.reset();
          }
        }
      }
      force(file);
    }
    force(out);
    if (!micro) {
      for (long count : repeats) {
        if (Math.abs(count - expectedRepeats(rows, rate)) > 2)
          throw new IllegalStateException(
              "observed " + count + " adjacent repeats, expected " + expectedRepeats(rows, rate));
      }
      System.out.println(
          "generated adjacent repeats per sensor="
              + Arrays.toString(repeats)
              + " pairs="
              + (rows - 1));
    }
  }

  static void rewrite(
      Path source,
      TsFileWriter target,
      String mode,
      Set<String> registered,
      AuthenticatedTsFileConfig inputConfig)
      throws Exception {
    try (var stream =
        inputConfig == null
            ? new TsFileSequenceReader(source.toString())
            : new TsFileSequenceReader(source.toString(), inputConfig)) {
      copyDeviceRows(stream, target, mode, registered);
    }
  }

  static void copyDeviceRows(
      TsFileSequenceReader stream, TsFileWriter target, String mode, Set<String> registered)
      throws Exception {
    copyDeviceRows(stream, target, mode, registered, null);
  }

  static void copyDeviceRows(
      TsFileSequenceReader stream,
      TsFileWriter target,
      String mode,
      Set<String> registered,
      Path shardPrefix)
      throws Exception {
    int shard = 0, shardRows = 0;
    try {
      var reader =
          new TsFileReader(stream); // ownership of the underlying reader stays with the caller
      var devices = stream.getAllDevicesIteratorWithIsAligned();
      while (devices.hasNext()) {
        var pair = devices.next();
        var schema = new ArrayList<IMeasurementSchema>();
        var paths = new ArrayList<org.apache.tsfile.read.common.Path>();
        var chunks = new TreeMap<>(stream.readChunkMetadataInDevice(pair.left));
        for (var entry : chunks.entrySet()) {
          if (entry.getKey().isEmpty() || entry.getValue().isEmpty()) continue;
          var s = stream.getMeasurementSchema(new ArrayList<>(entry.getValue()));
          boolean plain = mode.equals("Uncompressed");
          schema.add(
              new MeasurementSchema(
                  s.getMeasurementName(),
                  s.getType(),
                  plain ? TSEncoding.PLAIN : s.getEncodingType(),
                  plain || mode.equals("Light")
                      ? CompressionType.UNCOMPRESSED
                      : CompressionType.LZ4));
          paths.add(new org.apache.tsfile.read.common.Path(pair.left, entry.getKey(), true));
        }
        if (schema.isEmpty()) continue;
        if (target != null && registered.add(pair.left.toString())) {
          if (pair.right) target.registerAlignedTimeseries(pair.left, schema);
          else for (var s : schema) target.registerTimeseries(pair.left, s);
        }
        var records = reader.query(QueryExpression.create(paths, null));
        var batch = new Tablet(pair.left.toString(), schema, 1024);
        while (records.hasNext()) {
          var row = records.next();
          int i = batch.getRowSize();
          batch.addTimestamp(i, row.getTimestamp());
          for (int c = 0; c < schema.size(); c++) {
            var f = row.getFields().get(c);
            batch.addValue(
                schema.get(c).getMeasurementName(),
                i,
                f == null || f.getDataType() == null ? null : f.getObjectValue(f.getDataType()));
          }
          if (batch.getRowSize() == 1024 || !records.hasNext()) {
            if (shardPrefix != null && (target == null || shardRows >= SHARD)) {
              if (target != null) target.close();
              target =
                  writer(
                      shardPrefix.resolveSibling(
                          shardPrefix.getFileName()
                              + String.format(Locale.ROOT, "-%06d.tsfile", shard++)),
                      null);
              shardRows = 0;
              registered.clear();
            }
            if (registered.add(pair.left.toString())) {
              if (pair.right) target.registerAlignedTimeseries(pair.left, schema);
              else for (var s : schema) target.registerTimeseries(pair.left, s);
            }
            if (pair.right) target.writeAligned(batch);
            else target.writeTree(batch);
            shardRows += batch.getRowSize();
            batch.reset();
          }
        }
      }
    } finally {
      if (shardPrefix != null && target != null) target.close();
    }
  }

  static void inspect(Path file, AuthenticatedTsFileConfig cfg) throws Exception {
    try (var r = new TsFileSequenceReader(file.toString(), cfg);
        var ch = FileChannel.open(file)) {
      var am = r.getAuthenticatedFileManifest();
      var m = am.getManifest();
      long headers = r.getAuthenticatedCryptoHeader().getEncoded().remaining();
      long metadata = headers + am.getEncoded().remaining();
      long records = 0, whole = 0, positions = 0;
      // Directory record includes the container header, encoded directory, tag. Segment
      // frames carry one extra tag each. Nonce reservation records can occur between pages.
      for (var page : m.getPages()) {
        var buf = ByteBuffer.allocate(AuthenticatedSegmentContainerCodec.HEADER_SIZE);
        ch.position(page.getBodyOffset());
        while (buf.hasRemaining()) if (ch.read(buf) < 0) throw new java.io.EOFException();
        buf.flip();
        metadata += AuthenticatedSegmentContainerCodec.authenticatedDirectoryRecordLength(buf);
        metadata += (long) page.getSegmentCount() * SegmentDescriptor.GCM_TAG_SIZE;
        positions += page.getLogicalCount();
        records += page.getSegmentCount();
      }
      paper.bench.PaperProbe.startGeometry();
      var audit = r.auditAuthenticatedNonces();
      var stats = paper.bench.PaperProbe.endGeometry();
      if (stats.values().stream().mapToLong(Long::longValue).sum() != records)
        throw new IllegalStateException("Segment inventory mismatch");
      for (var entry : stats.entrySet()) {
        if (entry.getKey().startsWith("WHOLE_PAGE,")) whole += entry.getValue();
        System.out.println("UNIT\t" + file + "\t" + entry.getKey() + "," + entry.getValue());
      }
      metadata +=
          audit.getUseCount(AuthenticatedNonceAudit.Purpose.RESERVATION)
              * (long) r.getAuthenticatedEpochReservation().getEncoded().remaining();
      if (!audit.isUnique()) throw new IllegalStateException("duplicate nonce");
      System.out.printf(
          Locale.ROOT,
          "FILE\t%s\t%d\t%d\t%d\t%d\t%d\t%d\t%d%n",
          file,
          Files.size(file),
          metadata,
          m.getTotalPageCount(),
          records,
          positions,
          whole,
          audit.getTotalUseCount());
    }
  }

  public static void main(String[] args) throws Exception {
    String op = args[0], mode = args[1];
    if (op.equals("batch")) {
      var json = new com.google.gson.Gson();
      for (String line : Files.readAllLines(Path.of(args[1])))
        main(json.fromJson(line, String[].class));
      return;
    }
    TSFileDescriptor.getInstance()
        .getConfig()
        .setMaxNumberOfPointsInPage(
            mode.startsWith("IoTDB-SmallPage")
                ? Integer.parseInt(mode.substring("IoTDB-SmallPage".length()))
                : mode.equals("SmallPage") ? 1024 : 8192);
    var fileConfig = TSFileDescriptor.getInstance().getConfig();
    fileConfig.setTimeEncoder("TS_2DIFF");
    fileConfig.setCompressor(
        mode.equals("Uncompressed") || mode.equals("Light") ? "UNCOMPRESSED" : "LZ4");
    Path source = Path.of(args[2]);
    if (op.equals("verify-generated") || op.equals("verify-installed")) {
      verifyGenerated(
          source,
          Integer.parseInt(args[3]),
          Integer.parseInt(args[4]),
          args[5],
          args[6],
          Integer.parseInt(args[7]),
          op.equals("verify-installed") && !mode.equals("Plain")
              ? config(mode, "PAPER_KEY")
              : null);
      return;
    }
    if (op.equals("generate") || op.equals("write")) {
      generate(
          source,
          Integer.parseInt(args[3]),
          Integer.parseInt(args[4]),
          args[5],
          args[6],
          Integer.parseInt(args[7]),
          mode,
          op.equals("write") && !mode.equals("Plain") ? config(mode, "PAPER_KEY") : null);
      return;
    }
    if (op.equals("rewrite")) {
      try (var reader = new TsFileSequenceReader(source.toString())) {
        // Keep real inputs within the authenticated format's per-file page limit.
        copyDeviceRows(reader, null, mode, new HashSet<>(), Path.of(args[3]));
      }
      return;
    }
    var cfg = mode.equals("Plain") ? null : config(mode, "PAPER_KEY");
    if (op.equals("install-copy") || op.equals("cache")) {
      Path dest = Path.of(args[3]);
      if (op.equals("install-copy")) {
        Path tmp = dest.resolveSibling(dest.getFileName() + ".sealed");
        Files.copy(source, tmp);
        Files.move(tmp, dest, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
      } else Files.copy(source, dest);
    } else if (op.equals("install")) {
      Path dest = source.resolveSibling(source.getFileName() + ".sealed");
      main(new String[] {"convert", mode, source.toString(), dest.toString()});
      Files.move(dest, source, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
    } else if (op.equals("damage-private-fixture")) {
      // The runner passes only the disposable singleton fixture for root.fault.bad.
      boolean bad;
      long offset;
      try (var r = new TsFileSequenceReader(source.toString(), cfg)) {
        var devices = r.getAllDevices();
        bad = devices.size() == 1 && devices.get(0).toString().equals("root.fault.bad");
        if (!bad) return;
        var pages = r.getAuthenticatedFileManifest().getManifest().getPages();
        var last = pages.get(pages.size() - 1);
        offset = last.getBodyOffset() + last.getBodyLength() - 1;
      }
      try (var f = new java.io.RandomAccessFile(source.toFile(), "rw")) {
        f.seek(offset);
        int value = f.readUnsignedByte();
        f.seek(offset);
        f.writeByte(value ^ 1);
        f.getFD().sync();
      }
      System.out.println("DAMAGED_PRIVATE_FIXTURE " + source);
    } else if (op.equals("recover")) {
      if (cfg == null) {
        try (var r = new TsFileSequenceReader(source.toString())) {
          if (!r.isComplete() || r.getAllTimeseriesMetadata(true).isEmpty())
            throw new IllegalStateException("invalid file");
        }
      } else if (!AuthenticatedTsFileRepair.assess(source.toFile(), cfg).hasVerifiedReport())
        throw new IllegalStateException("could not recover committed file");
    } else if (op.equals("convert")) {
      if (cfg == null) {
        Files.copy(source, Path.of(args[3]));
        force(Path.of(args[3]));
        force(Path.of(args[3]).getParent());
      } else
        AuthenticatedTsFilePagePreservingConverter.convertEncodedPages(
            source.toFile(), Path.of(args[3]).toFile(), cfg, cfg.getSegmentLayoutMode());
    } else if (op.equals("inspect")) inspect(source, cfg);
    else if (op.equals("rewrap"))
      AuthenticatedTsFileKeyRewrapper.rewrap(source.toFile(), cfg, config(mode, "PAPER_NEXT_KEY"));
    else if (op.equals("compact")) {
      Path dest = Path.of(args[3]);
      List<Path> files;
      try (var children = Files.list(source)) {
        files = children.filter(p -> p.toString().endsWith(".tsfile")).sorted().toList();
      }
      if (files.isEmpty()) throw new IllegalArgumentException("empty compaction");
      // Each input shard has at most one million rows. The smallest lifecycle pages
      // hold 1,024 rows across six columns; 32 shards stay below MAX_PAGE_RECORDS.
      Files.createDirectory(dest);
      for (int first = 0; first < files.size(); first += 32) {
        compactFiles(
            files.subList(first, Math.min(first + 32, files.size())),
            dest.resolve(String.format(Locale.ROOT, "%06d.tsfile", first / 32)),
            mode,
            cfg);
      }
    } else throw new IllegalArgumentException(op);
  }

  static void compactFiles(List<Path> files, Path dest, String mode, AuthenticatedTsFileConfig cfg)
      throws Exception {
    var registered = new HashSet<String>();
    if (cfg != null) {
      var sources =
          files.stream().map(p -> new AuthenticatedTsFileRewriter.Source(p.toFile(), cfg)).toList();
      AuthenticatedTsFileRewriter.rewriteAtomically(
          sources,
          dest.toFile(),
          cfg,
          (readers, w) -> {
            try {
              for (var reader : readers) copyDeviceRows(reader, w, mode, registered);
            } catch (Exception e) {
              throw new java.io.IOException("compaction stream failed", e);
            }
          });
    } else {
      Path staging = dest.resolveSibling(dest.getFileName() + ".staging");
      try (var w = writer(staging, null)) {
        for (var f : files) rewrite(f, w, mode, registered, null);
      }
      force(staging);
      Files.move(staging, dest, StandardCopyOption.ATOMIC_MOVE);
      force(dest.getParent());
    }
  }
}
