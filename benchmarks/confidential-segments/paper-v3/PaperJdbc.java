package paper.bench;

import com.google.gson.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.sql.*;
import java.util.*;
import java.util.concurrent.*;

/** Single persistent connection for latency. Two concurrent connections for mixed throughput. */
public final class PaperJdbc {
  record Query(String id, String sql) {}

  static final Gson JSON = new GsonBuilder().serializeNulls().create();
  static final int TIMEOUT_LIMIT = 3;

  static Map<String, Integer> timeoutCounts(List<Path> history) throws IOException {
    var counts = new HashMap<String, Integer>();
    for (var path : history) {
      for (var line : Files.readAllLines(path)) {
        var sample = JsonParser.parseString(line).getAsJsonObject();
        if (sample.get("status").getAsString().equals("timeout"))
          counts.merge(sample.get("query").getAsString(), 1, Integer::sum);
      }
    }
    return counts;
  }

  static List<Query> activeQueries(
      List<Query> queries, Map<String, Integer> counts, BufferedWriter out, String mode)
      throws IOException {
    var active = new ArrayList<Query>();
    for (var q : queries) {
      if (counts.getOrDefault(q.id, 0) < TIMEOUT_LIMIT) active.add(q);
      else {
        out.write(
            JSON.toJson(
                Map.of(
                    "query",
                    q.id,
                    "phase",
                    mode,
                    "status",
                    "skipped_timeout",
                    "timeout_count",
                    counts.get(q.id))));
        out.newLine();
      }
    }
    out.flush();
    return active;
  }

  static void writeSample(
      Map<String, Object> sample, Map<String, Integer> counts, BufferedWriter out)
      throws IOException {
    String id = (String) sample.get("query");
    if (sample.get("status").equals("timeout")) counts.merge(id, 1, Integer::sum);
    sample.put("timeout_count", counts.getOrDefault(id, 0));
    sample.put("timeout_limit_reached", counts.getOrDefault(id, 0) >= TIMEOUT_LIMIT);
    out.write(JSON.toJson(sample));
    out.newLine();
    out.flush();
  }

  static void serial(
      Connection db,
      List<Query> queries,
      BufferedWriter out,
      int timeout,
      String mode,
      Map<String, Integer> counts,
      int warmups,
      int measurements)
      throws Exception {
    var active = activeQueries(queries, counts, out, mode);
    for (int round = 0; round < (mode.equals("timing") ? 1 + warmups + measurements : 1); round++) {
      var order = new ArrayList<>(active);
      Collections.shuffle(order, new Random(20261204L + round));
      for (var q : order) {
        if (counts.getOrDefault(q.id, 0) >= TIMEOUT_LIMIT) continue;
        var sample = query(db, q, timeout);
        sample.put(
            "phase",
            mode.equals("timing")
                ? (round == 0 ? "correctness" : round <= warmups ? "warmup" : "measured")
                : mode);
        sample.put("round", round);
        writeSample(sample, counts, out);
      }
    }
  }

  static Map<String, Object> query(Connection db, Query q, int timeout) throws Exception {
    var sample = new LinkedHashMap<String, Object>();
    sample.put("query", q.id);
    MessageDigest sha = MessageDigest.getInstance("SHA-256");
    var preview = new ArrayList<List<String>>();
    long rows = 0, points = 0;
    try (var stmt = db.createStatement()) {
      stmt.setQueryTimeout(timeout);
      long start = System.nanoTime();
      try (var rs = stmt.executeQuery(q.sql)) {
        var md = rs.getMetaData();
        int columns = md.getColumnCount();
        boolean[] timeColumn = new boolean[columns];
        for (int c = 1; c <= columns; c++)
          timeColumn[c - 1] = md.getColumnLabel(c).equalsIgnoreCase("Time");
        long deadline = start + TimeUnit.SECONDS.toNanos(timeout);
        while (rs.next()) {
          if ((rows & 1023) == 0 && System.nanoTime() > deadline) {
            // Closing the ResultSet releases the query; IoTDB does not implement cancel().
            throw new SQLTimeoutException("Client result-consumption deadline");
          }
          rows++;
          List<String> row = rows <= 256 ? new ArrayList<>() : null;
          for (int c = 1; c <= columns; c++) {
            String s = timeColumn[c - 1] ? Long.toString(rs.getLong(c)) : rs.getString(c);
            if (row != null) row.add(s);
            if (s == null) sha.update((byte) 0);
            else {
              if (!timeColumn[c - 1]) points++;
              sha.update((byte) 1);
              byte[] b = s.getBytes(StandardCharsets.UTF_8);
              int n = b.length;
              sha.update((byte) (n >>> 24));
              sha.update((byte) (n >>> 16));
              sha.update((byte) (n >>> 8));
              sha.update((byte) n);
              sha.update(b);
            }
          }
          if (row != null) preview.add(row);
        }
        sample.put("status", "ok");
      } catch (SQLException ex) {
        // IoTDB reports QUERY_TIMEOUT with a vendor status on some driver versions.
        String message = String.valueOf(ex.getMessage());
        // Fetching a result batch can wrap QueryTimeoutException in INTERNAL_SERVER_ERROR.
        boolean wrappedTimeout =
            message.startsWith("305: [INTERNAL_SERVER_ERROR(305)] Exception occurred: ")
                && message.contains(
                    " failed. org.apache.iotdb.commons.exception.QueryTimeoutException: Query"
                        + " execution is time out");
        if (!(ex instanceof SQLTimeoutException)
            && ex.getErrorCode() != org.apache.iotdb.rpc.TSStatusCode.QUERY_TIMEOUT.getStatusCode()
            && !message.matches("(?is).*\\b720\\s*[:\\]].*")
            && !wrappedTimeout) throw ex;
        sample.put("status", "timeout");
      }
      sample.put("ns", System.nanoTime() - start);
    }
    sample.put("rows", rows);
    sample.put("points", points);
    sample.put("sha256", HexFormat.of().formatHex(sha.digest()));
    if (rows <= 256) sample.put("values", preview);
    return sample;
  }

  static void mixed(
      List<Connection> connections,
      List<Query> queries,
      BufferedWriter out,
      int timeout,
      Map<String, Integer> counts,
      int warmups,
      int measurements)
      throws Exception {
    var executor = Executors.newFixedThreadPool(2);
    try {
      var active = activeQueries(queries, counts, out, "mixed");
      for (int round = 0; round < warmups + measurements; round++) {
        var order = new ArrayList<>(active);
        order.removeIf(q -> counts.getOrDefault(q.id, 0) >= TIMEOUT_LIMIT);
        if (order.isEmpty()) break;
        Collections.shuffle(order, new Random(20261204L + round));
        var queue = new ConcurrentLinkedQueue<>(order);
        var start = new CountDownLatch(1);
        var tasks = new ArrayList<Future<List<Map<String, Object>>>>();
        for (var db : connections)
          tasks.add(
              executor.submit(
                  () -> {
                    var part = new ArrayList<Map<String, Object>>();
                    start.await();
                    Query q;
                    while ((q = queue.poll()) != null) part.add(query(db, q, timeout));
                    return part;
                  }));
        long begin = System.nanoTime();
        start.countDown();
        var all = new ArrayList<Map<String, Object>>();
        for (var f : tasks) all.addAll(f.get());
        long ns = System.nanoTime() - begin;
        for (var sample : all) {
          sample.put("phase", round < warmups ? "warmup" : "measured");
          sample.put("round", round);
          sample.put("batch_ns", ns);
          writeSample(sample, counts, out);
        }
        out.flush();
      }
    } finally {
      executor.shutdownNow();
    }
  }

  public static void main(String[] args) throws Exception {
    Class.forName("org.apache.iotdb.jdbc.IoTDBDriver");
    String mode = args[0], url = args[1];
    try (var db = DriverManager.getConnection(url, "root", "root")) {
      if (mode.equals("reject-corrupt")) {
        try (var stmt = db.createStatement();
            var rows = stmt.executeQuery("SELECT x FROM root.fault.bad")) {
          while (rows.next()) rows.getObject(2);
        } catch (SQLException ex) {
          String message = String.valueOf(ex.getMessage()).toLowerCase(Locale.ROOT);
          if (!message.contains("authenticat")
              && !message.contains("tag mismatch")
              && !message.contains("aead")) throw ex;
          System.out.println("REJECTED_PRIVATE_CORRUPTION " + ex.getErrorCode());
          return;
        }
        throw new AssertionError("Corrupt selected payload completed successfully");
      }
      if (mode.equals("qt5")) {
        try (var stmt = db.createStatement();
            var rs =
                stmt.executeQuery(
                    Files.readString(Path.of(args[2])).strip().replaceFirst(";$", ""));
            var expected = Files.newBufferedReader(Path.of(args[3]))) {
          expected.readLine();
          String line;
          int count = 0;
          while ((line = expected.readLine()) != null) {
            String[] f = line.split(",", -1);
            if (!rs.next() || rs.getLong(1) != Long.parseLong(f[0]))
              throw new AssertionError("QT5 timestamp");
            for (int i = 1; i <= 2; i++) {
              double actual = rs.getDouble(i + 1);
              boolean absent = rs.wasNull();
              boolean missing = f[i].isBlank() || f[i].equalsIgnoreCase("null");
              if (absent != missing || !absent && actual != Double.parseDouble(f[i]))
                throw new AssertionError("QT5 value at " + f[0]);
            }
            count++;
          }
          if (rs.next() || count == 0) throw new AssertionError("QT5 cardinality");
          System.out.println("QT5_OK " + count);
        }
        return;
      }
      if (mode.equals("setup")) {
        try (var stmt = db.createStatement()) {
          for (String line : Files.readAllLines(Path.of(args[2]))) {
            String sql = line.strip().replaceFirst(";$", "");
            if (!sql.isEmpty()) stmt.execute(sql);
          }
        }
        return;
      }
      List<Query> queries = new ArrayList<>();
      for (String line : Files.readAllLines(Path.of(args[2]))) {
        String[] parts = line.split("\t", 2);
        queries.add(new Query(parts[0], parts[1]));
      }
      try (var out = Files.newBufferedWriter(Path.of(args[3]), StandardOpenOption.CREATE_NEW)) {
        int timeout = Integer.parseInt(args[4]);
        int warmups = Integer.getInteger("paper.warmups", 5);
        int measurements = Integer.getInteger("paper.measurements", 15);
        if (warmups < 0 || measurements < 1)
          throw new IllegalArgumentException("Invalid repetition counts");
        var history = new ArrayList<Path>();
        for (int i = 5; i < args.length; i++) history.add(Path.of(args[i]));
        var counts = timeoutCounts(history);
        if (mode.equals("mixed")) {
          try (var second = DriverManager.getConnection(url, "root", "root")) {
            mixed(List.of(db, second), queries, out, timeout, counts, warmups, measurements);
          }
          return;
        }
        serial(db, queries, out, timeout, mode, counts, warmups, measurements);
      }
    }
  }
}
