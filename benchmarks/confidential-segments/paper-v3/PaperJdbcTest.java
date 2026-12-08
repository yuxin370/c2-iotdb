package paper.bench;

import static org.junit.Assert.*;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.io.BufferedWriter;
import java.io.StringWriter;
import java.lang.reflect.Proxy;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.ResultSetMetaData;
import java.sql.SQLException;
import java.sql.SQLTimeoutException;
import java.sql.Statement;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.Test;

public class PaperJdbcTest {
  private Connection scriptedConnection(AtomicInteger attempts, Set<Integer> timeoutAttempts)
      throws Exception {
    var empty = failingConnection(null).createStatement();
    var stmt =
        (Statement)
            Proxy.newProxyInstance(
                getClass().getClassLoader(),
                new Class<?>[] {Statement.class},
                (proxy, method, args) -> {
                  if (method.getName().equals("executeQuery")) {
                    if (args[0].equals("slow")
                        && timeoutAttempts.contains(attempts.incrementAndGet()))
                      throw new SQLTimeoutException("test timeout");
                    return empty.executeQuery((String) args[0]);
                  }
                  if (method.getName().equals("setQueryTimeout")
                      || method.getName().equals("close")) return null;
                  throw new AssertionError(method);
                });
    return (Connection)
        Proxy.newProxyInstance(
            getClass().getClassLoader(),
            new Class<?>[] {Connection.class},
            (proxy, method, args) -> {
              if (method.getName().equals("createStatement")) return stmt;
              throw new AssertionError(method);
            });
  }

  private List<JsonObject> records(StringWriter out) {
    return out.toString().lines().map(s -> JsonParser.parseString(s).getAsJsonObject()).toList();
  }

  @Test
  public void cumulativeTimeoutsStopOnlyFailingQuery() throws Exception {
    var attempts = new AtomicInteger();
    var out = new StringWriter();
    PaperJdbc.serial(
        scriptedConnection(attempts, Set.of(1, 3, 5)),
        List.of(new PaperJdbc.Query("slow", "slow"), new PaperJdbc.Query("healthy", "healthy")),
        new BufferedWriter(out),
        60,
        "timing",
        new HashMap<>(),
        2,
        5);
    assertEquals(5, attempts.get());
    var samples = records(out);
    assertEquals(
        8, samples.stream().filter(s -> s.get("query").getAsString().equals("healthy")).count());
    var healthy =
        samples.stream().filter(s -> s.get("query").getAsString().equals("healthy")).toList();
    assertEquals(
        1,
        healthy.stream().filter(s -> s.get("phase").getAsString().equals("correctness")).count());
    assertEquals(
        2, healthy.stream().filter(s -> s.get("phase").getAsString().equals("warmup")).count());
    assertEquals(
        5, healthy.stream().filter(s -> s.get("phase").getAsString().equals("measured")).count());
    assertEquals(
        3, samples.stream().filter(s -> s.get("status").getAsString().equals("timeout")).count());
    assertEquals(
        1, samples.stream().filter(s -> s.get("timeout_limit_reached").getAsBoolean()).count());
  }

  @Test
  public void mixedAndDiagnosticPassesShareTimeoutBudget() throws Exception {
    var attempts = new AtomicInteger();
    var counts = new HashMap<>(Map.of("slow", 2));
    var out = new StringWriter();
    var queries =
        List.of(new PaperJdbc.Query("slow", "slow"), new PaperJdbc.Query("healthy", "healthy"));
    PaperJdbc.mixed(
        List.of(scriptedConnection(attempts, Set.of(1)), scriptedConnection(attempts, Set.of(1))),
        queries,
        new BufferedWriter(out),
        60,
        counts,
        2,
        5);
    assertEquals(1, attempts.get());
    assertEquals(
        7,
        records(out).stream().filter(s -> s.get("query").getAsString().equals("healthy")).count());
    assertEquals(
        5,
        records(out).stream()
            .filter(
                s ->
                    s.get("query").getAsString().equals("healthy")
                        && s.get("phase").getAsString().equals("measured"))
            .count());
    var diag = new StringWriter();
    PaperJdbc.serial(
        scriptedConnection(attempts, Set.of(1)),
        queries,
        new BufferedWriter(diag),
        60,
        "first",
        counts,
        2,
        5);
    assertEquals(1, attempts.get());
    var skipped =
        records(diag).stream()
            .filter(s -> s.get("query").getAsString().equals("slow"))
            .findFirst()
            .orElseThrow();
    assertEquals("skipped_timeout", skipped.get("status").getAsString());
    assertFalse(skipped.has("ns"));
  }

  @Test
  public void budgetIsRecoveredFromRealTimeoutsOnly() throws Exception {
    Path history = Files.createTempFile("paper-jdbc-history", ".jsonl");
    try {
      Files.writeString(
          history,
          """
          {"query":"q","status":"timeout"}
          {"query":"q","status":"ok"}
          {"query":"q","status":"timeout"}
          {"query":"q","status":"timeout"}
          {"query":"q","status":"skipped_timeout"}
          """);
      assertEquals(Map.of("q", 3), PaperJdbc.timeoutCounts(List.of(history)));
    } finally {
      Files.delete(history);
    }
  }

  @Test
  public void wrappedServerTimeoutIsRecorded() throws Exception {
    var failure =
        new SQLException(
            "305: [INTERNAL_SERVER_ERROR(305)] Exception occurred: SELECT v FROM root.paper.d"
                + " failed. org.apache.iotdb.commons.exception.QueryTimeoutException: Query"
                + " execution is time out");
    assertEquals(
        "timeout",
        PaperJdbc.query(failingConnection(failure), new PaperJdbc.Query("q", "SELECT v"), 60)
            .get("status"));
  }

  @Test
  public void unrelatedInternalServerErrorStillFails() throws Exception {
    var failure =
        new SQLException(
            "305: [INTERNAL_SERVER_ERROR(305)] Exception occurred: SELECT v FROM root.paper.d"
                + " failed. java.lang.IllegalStateException: invalid page");
    assertSame(
        failure,
        assertThrows(
            SQLException.class,
            () ->
                PaperJdbc.query(
                    failingConnection(failure), new PaperJdbc.Query("q", "SELECT v"), 60)));
  }

  private Connection failingConnection(SQLException failure) {
    var metadata =
        (ResultSetMetaData)
            Proxy.newProxyInstance(
                getClass().getClassLoader(),
                new Class<?>[] {ResultSetMetaData.class},
                (proxy, method, args) ->
                    switch (method.getName()) {
                      case "getColumnCount" -> 1;
                      case "getColumnLabel" -> "v";
                      default -> throw new AssertionError(method);
                    });
    var rows =
        (ResultSet)
            Proxy.newProxyInstance(
                getClass().getClassLoader(),
                new Class<?>[] {ResultSet.class},
                (proxy, method, args) ->
                    switch (method.getName()) {
                      case "getMetaData" -> metadata;
                      case "next" -> {
                        if (failure != null) throw failure;
                        yield false;
                      }
                      case "close" -> null;
                      default -> throw new AssertionError(method);
                    });
    var statement =
        (Statement)
            Proxy.newProxyInstance(
                getClass().getClassLoader(),
                new Class<?>[] {Statement.class},
                (proxy, method, args) -> {
                  if (method.getName().equals("executeQuery")) return rows;
                  if (method.getName().equals("close")
                      || method.getName().equals("setQueryTimeout")) return null;
                  throw new AssertionError(method);
                });
    return (Connection)
        Proxy.newProxyInstance(
            getClass().getClassLoader(),
            new Class<?>[] {Connection.class},
            (proxy, method, args) -> {
              if (method.getName().equals("createStatement")) return statement;
              throw new AssertionError(method);
            });
  }

  @Test
  public void resultDeadlineClosesQueryWithoutUnsupportedCancellation() throws Exception {
    AtomicBoolean closed = new AtomicBoolean();
    var metadata =
        (ResultSetMetaData)
            Proxy.newProxyInstance(
                getClass().getClassLoader(),
                new Class<?>[] {ResultSetMetaData.class},
                (proxy, method, args) ->
                    switch (method.getName()) {
                      case "getColumnCount" -> 1;
                      case "getColumnLabel" -> "v";
                      default -> throw new AssertionError(method);
                    });
    var rows =
        (ResultSet)
            Proxy.newProxyInstance(
                getClass().getClassLoader(),
                new Class<?>[] {ResultSet.class},
                (proxy, method, args) ->
                    switch (method.getName()) {
                      case "getMetaData" -> metadata;
                      case "next" -> true;
                      case "close" -> {
                        closed.set(true);
                        yield null;
                      }
                      default -> throw new AssertionError(method);
                    });
    var statement =
        (Statement)
            Proxy.newProxyInstance(
                getClass().getClassLoader(),
                new Class<?>[] {Statement.class},
                (proxy, method, args) ->
                    switch (method.getName()) {
                      case "executeQuery" -> rows;
                      case "close", "setQueryTimeout" -> null;
                      default -> throw new AssertionError(method);
                    });
    var connection =
        (Connection)
            Proxy.newProxyInstance(
                getClass().getClassLoader(),
                new Class<?>[] {Connection.class},
                (proxy, method, args) -> {
                  if (method.getName().equals("createStatement")) return statement;
                  throw new AssertionError(method);
                });
    assertEquals(
        "timeout",
        PaperJdbc.query(connection, new PaperJdbc.Query("q", "SELECT v"), 0).get("status"));
    assertTrue(closed.get());
  }
}
