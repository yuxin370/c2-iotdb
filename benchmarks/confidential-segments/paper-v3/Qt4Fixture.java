import java.io.BufferedInputStream;
import java.io.DataInputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;

import org.apache.tsfile.common.conf.TSFileDescriptor;
import org.apache.tsfile.encrypt.segment.AuthenticatedTsFileConfig;
import org.apache.tsfile.encrypt.segment.SegmentLayoutMode;
import org.apache.tsfile.enums.TSDataType;
import org.apache.tsfile.file.metadata.enums.CompressionType;
import org.apache.tsfile.file.metadata.enums.TSEncoding;
import org.apache.tsfile.write.TsFileWriter;
import org.apache.tsfile.write.record.Tablet;
import org.apache.tsfile.write.schema.IMeasurementSchema;
import org.apache.tsfile.write.schema.MeasurementSchema;
import org.apache.tsfile.write.writer.AuthenticatedTsFilePagePreservingConverter;
import org.apache.tsfile.write.writer.AuthenticatedTsFileSelectiveConverter;

/** Third-draft QT4 fixed-window fixture and independent full-result JDBC oracle. */
public class Qt4Fixture {
  static final long START = 1000000000003L;
  static final int ROWS = 100000;
  static final int PERIOD = 5000;

  static float[][] projections(Path pack) throws Exception {
    float[][] values = new float[PERIOD][3];
    try (var in = new DataInputStream(new BufferedInputStream(Files.newInputStream(pack)))) {
      if (in.readInt() != 0x43325032) throw new IllegalArgumentException("Invalid template");
      in.skipNBytes(24);
      for (float[] row : values) {
        for (int c = 0; c < 3; c++) row[c] = in.readFloat();
        in.skipNBytes(8);
      }
    }
    return values;
  }

  static boolean matches(int row, int hits, boolean clustered) {
    return (clustered ? row : (long) row * 61803 % ROWS) < hits;
  }

  static float[][] formalProjections(Path shard) throws Exception {
    float[][] values = new float[ROWS][3];
    var columns = new ArrayList<org.apache.tsfile.read.common.Path>();
    for (int c = 2; c <= 4; c++) {
      columns.add(new org.apache.tsfile.read.common.Path("root.qt4.formal", "v" + c, true));
    }
    try (var reader = new org.apache.tsfile.read.TsFileReader(
        new org.apache.tsfile.read.TsFileSequenceReader(shard.toString()))) {
      var rows = reader.query(org.apache.tsfile.read.expression.QueryExpression.create(columns, null));
      for (int i = 0; i < ROWS; i++) {
        if (!rows.hasNext()) throw new AssertionError("Truncated formal window");
        var record = rows.next();
        if (record.getTimestamp() != START + (FormalQt4Data.FIRST + i) * 1000L) {
          throw new AssertionError("Wrong formal window at row " + i);
        }
        for (int c = 0; c < 3; c++) values[i][c] = record.getFields().get(c).getFloatV();
      }
      if (rows.hasNext()) throw new AssertionError("Unexpected rows after formal window");
    }
    return values;
  }

  static void write(Path file, String device, int hits, boolean clustered, float[][] values)
      throws Exception {
    List<IMeasurementSchema> schemas = new ArrayList<>();
    for (int i = 1; i <= 4; i++) {
      schemas.add(new MeasurementSchema("v" + i, TSDataType.FLOAT, TSEncoding.RLE, CompressionType.LZ4));
    }
    TSFileDescriptor.getInstance().getConfig().setMaxNumberOfPointsInPage(8192);
    try (var writer = new TsFileWriter(file.toFile())) {
      writer.registerAlignedTimeseries(device, schemas);
      Tablet batch = new Tablet(device, schemas, 1000);
      for (int base = 0; base < ROWS; base += 1000) {
        for (int i = 0; i < 1000; i++) {
          int row = base + i;
          batch.addTimestamp(i, START + row * 1000L);
          batch.addValue(i, 0, matches(row, hits, clustered) ? 1f : 0f);
          for (int c = 0; c < 3; c++) batch.addValue(i, c + 1, values[row % PERIOD][c]);
        }
        writer.writeAligned(batch);
        batch.reset();
      }
    }
  }

  static void verify(Statement statement, String sql, int expectedRows, boolean clustered,
      float[][] values, int firstRow, int windowRows, int deviceHits, int windowBase)
      throws Exception {
    int count = 0;
    try (ResultSet rs = statement.executeQuery(sql)) {
      if (rs.getMetaData().getColumnCount() != 4) throw new AssertionError("Expected time and three values");
      for (int row = firstRow; row < firstRow + windowRows; row++) {
        if (!matches(row, deviceHits, clustered)) continue;
        if (!rs.next() || rs.getLong(1) != START + (row + windowBase) * 1000L) {
          throw new AssertionError("Wrong or missing timestamp at input row " + row);
        }
        for (int c = 0; c < 3; c++) {
          float actual = rs.getFloat(c + 2);
          if (rs.wasNull() || Float.compare(actual, values[row % values.length][c]) != 0) {
            throw new AssertionError("Wrong projected value at row " + row + ", column " + c);
          }
        }
        count++;
      }
      if (rs.next() || count != expectedRows) throw new AssertionError("Incorrect result cardinality");
    }
  }

  public static void main(String[] args) throws Exception {
    boolean formal = args[0].equals("verify-formal");
    boolean verifying = formal || args[0].equals("verify");
    if (args[0].equals("load") || verifying) {
      Class.forName("org.apache.iotdb.jdbc.IoTDBDriver");
    }
    if (args[0].equals("write") || verifying) {
      float[][] values = formal ? formalProjections(Path.of(args[1])) : projections(Path.of(args[1]));
      List<String> cases = Files.readAllLines(Path.of(args[2]));
      try (Connection db = verifying ? DriverManager.getConnection(args[3], "root", "root") : null;
           Statement statement = db == null ? null : db.createStatement()) {
        for (String line : cases) {
          String[] fields = line.split("\t");
          int hits = Integer.parseInt(fields[1]);
          String device = fields[3];
          boolean clustered = device.startsWith("clustered_");
          int deviceHits = Integer.parseInt(device.split("_")[1]);
          if (db == null) {
            Path file = Path.of(args[3], device + ".tsfile");
            if (!Files.exists(file)) write(file, "root.qt4." + device, deviceHits, clustered, values);
          } else {
            verify(statement, fields[2], hits, clustered, values, Integer.parseInt(fields[4]),
                Integer.parseInt(fields[5]), deviceHits, formal ? FormalQt4Data.FIRST : 0);
            System.out.printf("PASS %s rows=%d%n", fields[0], hits);
          }
        }
      }
    } else if (args[0].equals("seal")) {
      var key = HexFormat.of().parseHex(System.getenv("IOTDB_AUTHENTICATED_TSFILE_MASTER_KEY_HEX"));
      var whole = AuthenticatedTsFileConfig.builder(key).segmentLayoutMode(SegmentLayoutMode.FORCE_WHOLE_PAGE).build();
      var fixed = AuthenticatedTsFileConfig.builder(key).segmentLayoutMode(SegmentLayoutMode.FORCE_SEGMENTED)
          .segmentTargetLogicalPositions(1024).build();
      Path source = Path.of(args[1]);
      try (var paths = Files.walk(source)) {
        for (Path file : paths.filter(p -> p.toString().endsWith(".tsfile")).toList()) {
          Path rel = source.relativize(file);
          Path page = Path.of(args[2]).resolve(rel);
          Path segment = Path.of(args[3]).resolve(rel);
          Files.createDirectories(page.getParent());
          Files.createDirectories(segment.getParent());
          AuthenticatedTsFilePagePreservingConverter.convert(file.toFile(), page.toFile(), whole);
          AuthenticatedTsFileSelectiveConverter.convert(file.toFile(), segment.toFile(), fixed);
        }
      }
    } else if (args[0].equals("load")) {
      try (Connection db = DriverManager.getConnection(args[1], "root", "root");
           Statement stmt = db.createStatement()) {
        stmt.execute("CREATE DATABASE root.qt4");
        stmt.execute("LOAD '" + args[2].replace("'", "''") + "'");
        stmt.execute("FLUSH");
        if (args.length == 4 && args[3].equals("formal")) {
          try (ResultSet rs = stmt.executeQuery(
              "SELECT count(v1),count(v2),count(v3),count(v4),count(v5) FROM root.qt4.formal")) {
            if (!rs.next()) throw new AssertionError("Missing full-series count");
            for (int c = 1; c <= 5; c++) {
              if (rs.getLong(c) != FormalQt4Data.ROWS) throw new AssertionError("Missing sensor rows");
            }
            if (rs.next()) throw new AssertionError("Extra count row");
            System.out.println("PASS count(v1..v5) = 100000000 each");
          }
        }
      }
    } else {
      throw new IllegalArgumentException("Expected write, seal, load or verify");
    }
  }
}
