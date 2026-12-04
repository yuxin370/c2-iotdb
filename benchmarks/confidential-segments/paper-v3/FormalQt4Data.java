import java.io.BufferedWriter;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.DigestInputStream;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.SplittableRandom;

import org.apache.tsfile.common.conf.TSFileDescriptor;
import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.file.metadata.enums.CompressionType;
import org.apache.tsfile.file.metadata.enums.TSEncoding;
import org.apache.tsfile.read.TsFileReader;
import org.apache.tsfile.read.TsFileSequenceReader;
import org.apache.tsfile.read.expression.QueryExpression;
import org.apache.tsfile.write.TsFileWriter;
import org.apache.tsfile.write.record.Tablet;
import org.apache.tsfile.write.schema.IMeasurementSchema;
import org.apache.tsfile.write.schema.MeasurementSchema;

/** Generate the 100M-row base and verify every persisted value before publishing a manifest. */
public class FormalQt4Data {
  static final String DEVICE = "root.qt4.formal";
  static final long START = 1000000000003L;
  static final int ROWS = 100_000_000;
  static final int WINDOW = 100_000;
  static final int FIRST = 50_000_000;
  static final int SENSORS = 5;
  static final int BATCH = 1000;
  static final int[] HITS = {100, 1000, 10000, 50000, WINDOW};

  // Sample exactly half the transitions in each block without replacement. A change selects
  // a different exactly representable FLOAT so encoding precision cannot fabricate repeats.
  static class Sensor {
    final SplittableRandom random;
    int repeatsLeft;
    int value;

    Sensor(int column) {
      random = new SplittableRandom(20261204L + column);
    }

    float next(int row) {
      int remaining = BATCH - row % BATCH;
      if (remaining == BATCH) repeatsLeft = BATCH / 2;
      if (random.nextInt(remaining) < repeatsLeft) {
        repeatsLeft--;
      } else {
        value = (value + 1 + random.nextInt(8191)) & 8191;
      }
      return value;
    }
  }

  static Sensor[] sensors() {
    Sensor[] sensors = new Sensor[SENSORS];
    Arrays.setAll(sensors, Sensor::new);
    return sensors;
  }

  static String predicateName(int k) {
    return (k % 2 == 0 ? "clustered_" : "dispersed_") + HITS[k / 2];
  }

  static float predicate(int k, int row) {
    int pos = row - FIRST;
    return (k % 2 == 0 ? pos : pos * 61803L % WINDOW) < HITS[k / 2] ? 1f : 0f;
  }

  static List<IMeasurementSchema> schema(boolean window) {
    List<IMeasurementSchema> columns = new ArrayList<>();
    for (int c = 0; c < SENSORS + (window ? HITS.length * 2 : 0); c++) {
      String name = c < SENSORS ? "v" + (c + 1) : predicateName(c - SENSORS);
      columns.add(new MeasurementSchema(name, TSDataType.FLOAT, TSEncoding.RLE, CompressionType.LZ4));
    }
    return columns;
  }

  static void write(Path file, int first, int end, List<IMeasurementSchema> columns,
      Sensor[] sensors) throws Exception {
    try (var writer = new TsFileWriter(file.toFile())) {
      writer.registerAlignedTimeseries(DEVICE, columns);
      Tablet batch = new Tablet(DEVICE, columns, BATCH);
      for (int base = first; base < end; base += BATCH) {
        for (int i = 0; i < BATCH; i++) batch.getTimestamps()[i] = START + 1000L * (base + i);
        for (int c = 0; c < columns.size(); c++) {
          float[] values = (float[]) batch.getValues()[c];
          for (int i = 0; i < BATCH; i++) {
            values[i] = c < SENSORS ? sensors[c].next(base + i) : predicate(c - SENSORS, base + i);
          }
        }
        batch.setRowSize(BATCH);
        writer.writeAligned(batch);
        batch.reset();
      }
    }
  }

  static void verify(Path file, int first, int end, List<IMeasurementSchema> columns,
      Sensor[] oracle, float[] previous, long[] repeats, int[] hits) throws Exception {
    var paths = new ArrayList<org.apache.tsfile.read.common.Path>();
    for (var c : columns) paths.add(new org.apache.tsfile.read.common.Path(DEVICE, c.getMeasurementName(), true));
    try (var reader = new TsFileReader(new TsFileSequenceReader(file.toString()))) {
      var rows = reader.query(QueryExpression.create(paths, null));
      int row = first;
      while (rows.hasNext()) {
        var record = rows.next();
        if (row >= end || record.getTimestamp() != START + 1000L * row) {
          throw new IllegalStateException("Timestamp mismatch in " + file + " at " + row);
        }
        for (int c = 0; c < columns.size(); c++) {
          float actual = record.getFields().get(c).getFloatV();
          float expected = c < SENSORS ? oracle[c].next(row) : predicate(c - SENSORS, row);
          if (actual != expected) throw new IllegalStateException("Mismatch at " + row + "/" + c);
          if (c < SENSORS) {
            if (row > 0 && actual == previous[c]) repeats[c]++;
            previous[c] = actual;
          } else if (actual == 1) {
            hits[c - SENSORS]++;
          }
        }
        row++;
      }
      if (row != end) throw new IllegalStateException("Missing rows in " + file);
    }
  }

  static String digest(Path path) throws Exception {
    var sha = MessageDigest.getInstance("SHA-256");
    try (InputStream in = new DigestInputStream(Files.newInputStream(path), sha)) {
      in.transferTo(java.io.OutputStream.nullOutputStream());
    }
    return HexFormat.of().formatHex(sha.digest());
  }

  public static void main(String[] args) throws Exception {
    Path dir = Files.createDirectory(Path.of(args[0]));
    Path data = Files.createDirectory(dir.resolve("inputs"));
    Path pending = dir.resolve("manifest.partial");
    TSFileDescriptor.getInstance().getConfig().setMaxNumberOfPointsInPage(8192);
    Sensor[] source = sensors(), oracle = sensors();
    float[] previous = new float[SENSORS];
    long[] repeats = new long[SENSORS];
    int[] hits = new int[HITS.length * 2];
    try (BufferedWriter manifest = Files.newBufferedWriter(pending)) {
      manifest.write("file\tfirst_row\trows\tbytes\tsha256\n");
      for (int first = 0; first < ROWS;) {
        int end = first == FIRST ? FIRST + WINDOW : (first / 1000000 + 1) * 1000000;
        Path file = data.resolve("part-" + first + ".tsfile");
        var columns = schema(first == FIRST);
        write(file, first, end, columns, source);
        verify(file, first, end, columns, oracle, previous, repeats, hits);
        manifest.write(dir.relativize(file) + "\t" + first + "\t" + (end-first) + "\t"
            + Files.size(file) + "\t" + digest(file) + "\n");
        manifest.flush();
        first = end;
      }
    }
    try (var out = Files.newBufferedWriter(dir.resolve("repetition.tsv"))) {
      out.write("sensor\trepeats\tadjacent_pairs\tratio\n");
      for (int c = 0; c < SENSORS; c++) {
        if (Math.abs(2 * repeats[c] - (ROWS - 1)) != 1) throw new IllegalStateException("Repeat count");
        out.write("v" + (c + 1) + "\t" + repeats[c] + "\t" + (ROWS - 1) + "\t"
            + (repeats[c] / (double)(ROWS - 1)) + "\n");
      }
    }
    try (var out = Files.newBufferedWriter(dir.resolve("queries.tsv"))) {
      out.write("query\thits\tsql\n");
      for (int k = 0; k < hits.length; k++) {
        if (hits[k] != HITS[k / 2]) throw new IllegalStateException("Wrong selectivity");
        String name = predicateName(k);
        out.write(name + "\t" + hits[k] + "\tSELECT v2,v3,v4 FROM " + DEVICE + " WHERE time >= "
            + (START + 1000L * FIRST) + " AND time < " + (START + 1000L * (FIRST + WINDOW))
            + " AND " + name + " > 0\n");
      }
    }
    Files.move(pending, dir.resolve("manifest.tsv"));
  }
}
