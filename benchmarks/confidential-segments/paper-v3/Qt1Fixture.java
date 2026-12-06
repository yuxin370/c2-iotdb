import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.DriverManager;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Map;
import java.util.SplittableRandom;
import java.util.TreeMap;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

import org.apache.tsfile.file.MetaMarker;
import org.apache.tsfile.file.metadata.IDeviceID;
import org.apache.tsfile.read.TsFileSequenceReader;

/** Time-window AVG workload from Table 2 and section 6.5.1 of the third draft. */
public class Qt1Fixture {
  static final long SEED = 20261204;
  static final int COLUMNS = FormalQt4Data.SENSORS;
  static final int ROWS = FormalQt4Data.ROWS;

  record Window(String name, int first, int length) {
    int end() {
      return first + length;
    }

    String sql() {
      String columns = IntStream.rangeClosed(1, COLUMNS).mapToObj(c -> "AVG(v" + c + ")")
          .collect(Collectors.joining(", "));
      long lower = FormalQt4Data.START + 1000L * first - 1;
      long upper = FormalQt4Data.START + 1000L * end();
      return "SELECT " + columns + " FROM " + FormalQt4Data.DEVICE
          + " WHERE time > " + lower + " AND time < " + upper;
    }
  }

  static int measurePages(Path data, Path output) throws Exception {
    var counts = new TreeMap<Integer, Integer>();
    var device = IDeviceID.Factory.DEFAULT_FACTORY.create(FormalQt4Data.DEVICE);
    try (var files = Files.walk(data)) {
      for (Path file : files.filter(p -> p.toString().endsWith(".tsfile")).toList()) {
        try (var reader = new TsFileSequenceReader(file.toString())) {
          for (var meta : reader.readChunkMetadataInDevice(device).get("")) {
            reader.position(meta.getOffsetOfChunkHeader());
            var header = reader.readChunkHeader(reader.readMarker());
            boolean multi = (header.getChunkType() & 0x3f) == MetaMarker.CHUNK_HEADER;
            long end = reader.position() + header.getDataSize();
            while (reader.position() < end) {
              var page = reader.readPageHeader(header.getDataType(), multi);
              int n = Math.toIntExact((multi ? page.getStatistics() : meta.getStatistics()).getCount());
              counts.merge(n, 1, Integer::sum);
              reader.skipPageData(page);
            }
            if (reader.position() != end) throw new IllegalStateException("Invalid time chunk");
          }
        }
      }
    }
    long total = counts.entrySet().stream().mapToLong(e -> (long)e.getKey() * e.getValue()).sum();
    if (total != ROWS) throw new IllegalStateException("Resident time-page row count " + total);
    var lines = new ArrayList<String>();
    lines.add("rows_per_time_page\tpages");
    counts.forEach((rows, pages) -> lines.add(rows + "\t" + pages));
    Files.write(output.resolve("time-pages.tsv"), lines);
    return counts.entrySet().stream().max(Map.Entry.comparingByValue()).orElseThrow().getKey();
  }

  static void prepare(Path data, Path output, String scope, boolean payload) throws Exception {
    int page = measurePages(data, output);
    var windows = new ArrayList<Window>();
    int[] lengths = {Math.max(1, Math.round(page / 16f)), Math.max(1, Math.round(page / 4f)), page, 16 * page};
    String[] names = {"p1_16", "p1_4", "p1", "p16"};
    var random = new SplittableRandom(SEED);
    if (!scope.equals("full")) {
      for (int i = 0; i < lengths.length; i++) {
        for (int sample = 1; sample <= 3; sample++) {
          int first = random.nextInt(ROWS - lengths[i] + 1);
          windows.add(new Window(names[i] + "_s" + sample, first, lengths[i]));
        }
      }
    }
    if (!scope.equals("ranges")) windows.add(new Window("full", 0, ROWS));

    // The generator was independently verified against every persisted sample at dataset freeze.
    // These FLOAT values are small integers, so integer prefix sums give an exact AVG numerator.
    var sums = new TreeMap<Integer, long[]>();
    windows.forEach(w -> { sums.put(w.first(), null); sums.put(w.end(), null); });
    var sensors = FormalQt4Data.sensors();
    long[] prefix = new long[COLUMNS];
    int row = 0;
    for (var e : sums.entrySet()) {
      while (row < e.getKey()) {
        for (int c = 0; c < COLUMNS; c++) prefix[c] += (long)sensors[c].next(row);
        row++;
      }
      e.setValue(prefix.clone());
    }
    var lines = new ArrayList<String>();
    for (Window w : windows) {
      StringBuilder line = new StringBuilder(w.name()).append("\t1\t").append(payload ? w.sql().replaceAll("AVG\\(v([1-5])\\)", "AVG(v$1 + 1)") : w.sql())
          .append('\t').append(w.first()).append('\t').append(w.length());
      for (int c = 0; c < COLUMNS; c++) {
        line.append('\t').append(sums.get(w.end())[c] - sums.get(w.first())[c] + (payload ? w.length() : 0));
      }
      lines.add(line.toString());
    }
    Files.write(output.resolve("cases.tsv"), lines);
    System.out.println("QT1 time-page mode=" + page + " positions, windows=" + windows.size());
  }

  static void verify(Path cases, String url) throws Exception {
    Class.forName("org.apache.iotdb.jdbc.IoTDBDriver");
    try (var db = DriverManager.getConnection(url, "root", "root"); var stmt = db.createStatement()) {
      for (String line : Files.readAllLines(cases)) {
        String[] f = line.split("\t");
        int length = Integer.parseInt(f[4]);
        try (var rows = stmt.executeQuery(f[2])) {
          if (!rows.next() || rows.getMetaData().getColumnCount() != COLUMNS) {
            throw new AssertionError("Expected five averages: " + f[0]);
          }
          for (int c = 0; c < COLUMNS; c++) {
            double expected = Long.parseLong(f[c + 5]) / (double)length;
            double actual = rows.getDouble(c + 1);
            if (rows.wasNull() || !Double.isFinite(actual) || Math.abs(actual - expected) > 1e-8) {
              throw new AssertionError(f[0] + " v" + (c+1) + " expected=" + expected + " actual=" + actual);
            }
          }
          if (rows.next()) throw new AssertionError("Extra aggregate row");
        }
        System.out.println("PASS " + f[0] + " input_rows=" + length);
      }
    }
  }

  public static void main(String[] args) throws Exception {
    if (args[0].equals("prepare")) prepare(Path.of(args[1]), Path.of(args[2]), args[3], args.length > 4 && args[4].equals("payload"));
    else if (args[0].equals("verify")) verify(Path.of(args[1]), args[2]);
    else throw new IllegalArgumentException(Arrays.toString(args));
  }
}
