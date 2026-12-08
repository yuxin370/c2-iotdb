package paper.bench;

import java.nio.file.*;
import java.util.*;
import org.junit.runner.*;
import org.junit.runner.notification.*;

public final class SuiteChecks {
  public static void main(String[] args) throws Exception {
    if (args[0].equals("link")) {
      for (String line : Files.readAllLines(Path.of(args[1]))) {
        Class.forName(line, false, SuiteChecks.class.getClassLoader()).getDeclaredMethods();
      }
      return;
    }
    var checks = new LinkedHashMap<String, List<String>>();
    String rw = "org.apache.tsfile.write.AuthenticatedTsFileReadWriteTest";
    checks.put(
        rw,
        List.of(
            "testVersion5RequiresKeyAndRejectsWrongKey",
            "testManifestTamperFailsBeforeMetadataUse",
            "testSegmentedPageStreamReturnsVerifiedPrefixAndRejectsLaterCorruption",
            "testPageTamperAndTrailingGarbageFailClosed",
            "testPartialAuthenticatedStructuresFailClosed",
            "testRepeatedAppendAndRewrapPreservesNonceUniqueness"));
    checks.put(
        "org.apache.iotdb.db.storageengine.dataregion.security.AuthenticatedTsFileAccessTest",
        List.of(
            "testDeletionTamperingReorderingAndIncompleteTailAbortQuery",
            "testDeletionLogCannotBeMovedAcrossFileIdentitiesOrLogRoles",
            "testAuthenticatedFileRejectsUnprotectedDeletionLog"));
    checks.put(
        "org.apache.tsfile.write.writer.AuthenticatedLifecycleFailpointTest",
        List.of("testEveryStableLifecycleFailpointExitsInSubprocessAndKeepsCommittedTarget"));
    boolean passed = true;
    try (var out = Files.newBufferedWriter(Path.of(args[1]), StandardOpenOption.CREATE_NEW)) {
      out.write("class,scenario,passed\n");
      for (var group : checks.entrySet())
        for (String method : group.getValue()) {
          Result r = new JUnitCore().run(Request.method(Class.forName(group.getKey()), method));
          boolean ok = r.wasSuccessful() && r.getRunCount() == 1;
          out.write(group.getKey() + "," + method + "," + ok + "\n");
          out.flush();
          for (Failure f : r.getFailures()) System.err.println(f.getTrace());
          passed &= ok;
        }
    }
    if (!passed) throw new AssertionError("See scenarios.csv and fault log");
  }
}
