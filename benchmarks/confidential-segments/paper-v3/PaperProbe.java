package paper.bench;

import java.lang.instrument.Instrumentation;
import java.lang.management.ManagementFactory;
import java.lang.ref.*;
import java.lang.reflect.*;
import java.nio.file.*;
import java.security.*;
import java.security.spec.AlgorithmParameterSpec;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.LongAdder;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import org.apache.tsfile.encrypt.segment.*;
import org.apache.tsfile.read.common.block.TsBlock;
import org.apache.tsfile.read.common.block.TsBlockBuilder;
import org.apache.tsfile.block.column.ColumnBuilder;
import org.apache.tsfile.block.column.Column;
import org.apache.tsfile.read.common.block.column.*;

/** Diagnostic pass only. The driver admits exactly one SELECT at a time to the private node. */
public final class PaperProbe {
  private static final com.sun.management.ThreadMXBean ALLOCATION =
      (com.sun.management.ThreadMXBean) ManagementFactory.getThreadMXBean();
  private static Instrumentation instrumentation;
  private static volatile Sample active;
  private static final ThreadLocal<ArrayDeque<Frame>> STACK =
      ThreadLocal.withInitial(ArrayDeque::new);
  private static final ThreadLocal<TsBlockBuilder> MERGE_BUILDER = new ThreadLocal<>();

  public static void premain(String args, Instrumentation inst) {
    instrumentation = inst;
  }

  private static final class Sample {
    final String id;
    final boolean memory;
    final long allocatedBytes = ALLOCATION.getTotalThreadAllocatedBytes();
    final long gcMillis = gcMillis();
    final long gcCount = gcCount();
    final long cpuNanos = processCpuNanos();
    final long compilationMillis = ManagementFactory.getCompilationMXBean().getTotalCompilationTime();
    final Map<String, LongAdder> counts = new ConcurrentHashMap<>();
    final Set<Identity> objects = new HashSet<>();
    final ReferenceQueue<Object> released = new ReferenceQueue<>();
    final Set<Unit> descriptors = new HashSet<>();

    Sample(String id, boolean memory) {
      this.id = id;
      this.memory = memory;
    }

    void add(String key, long n) {
      counts.computeIfAbsent(key, k -> new LongAdder()).add(n);
    }
  }

  private record Unit(java.util.UUID file, int epoch, long nonce) {}

  private static final boolean trackDependencies = "1".equals(System.getenv("PAPER_DEPENDENCIES"));

  private record Frame(Sample sample, String stage, long start, long[] children) {}

  private static final class Identity extends WeakReference<Object> {
    final int hash;

    Identity(Object v, ReferenceQueue<Object> queue) {
      super(v, queue);
      hash = System.identityHashCode(v);
    }

    public int hashCode() {
      return hash;
    }

    public boolean equals(Object other) {
      return this == other || (other instanceof Identity i && get() != null && get() == i.get());
    }
  }

  private static final String auditDir = System.getenv("PAPER_NONCE_AUDIT");
  private static final Map<Cipher, String> encryption =
      Collections.synchronizedMap(new WeakHashMap<>());

  public static void cipherInit(Cipher cipher, int mode, Key key, AlgorithmParameterSpec spec)
      throws Exception {
    if (auditDir == null) return;
    if (mode != Cipher.ENCRYPT_MODE || !(spec instanceof GCMParameterSpec gcm)) {
      encryption.remove(cipher);
      return;
    }
    var digest = MessageDigest.getInstance("SHA-256");
    digest.update(HexFormat.of().parseHex(System.getenv("PAPER_AUDIT_SALT")));
    byte[] k = key.getEncoded();
    digest.update(k);
    Arrays.fill(k, (byte) 0);
    encryption.put(cipher, HexFormat.of().formatHex(digest.digest(gcm.getIV())));
  }

  public static void cipherFinished(Cipher cipher) throws Exception {
    if (auditDir == null) return;
    String token = encryption.get(cipher);
    if (token != null) {
      // A child may halt without running shutdown hooks. Persist each successful encryption.
      Files.writeString(
          Path.of(auditDir, ProcessHandle.current().pid() + ".tokens"),
          token + "\n",
          StandardOpenOption.CREATE,
          StandardOpenOption.APPEND);
    }
  }

  private static Map<String, Long> geometry;

  public static void startGeometry() {
    geometry = new TreeMap<>();
  }

  public static void geometry(SegmentDescriptor d) {
    if (geometry == null) return;
    String key = d.getSegmentKind() + "," + d.getLogicalCount() + "," + d.getCiphertextLength();
    geometry.merge(key, 1L, Long::sum);
  }

  public static Map<String, Long> endGeometry() {
    var values = geometry;
    geometry = null;
    return values;
  }

  public static synchronized void begin(String id, String sql) {
    if (sql == null || !sql.trim().toLowerCase(Locale.ROOT).startsWith("select ")) return;
    if (active != null && active.id.equals(id)) return;
    if (active != null) active.add("overlapping_queries", 1);
    Sample next = new Sample(id, sql.equals(System.getenv("PAPER_MEMORY_SQL")));
    if (active != null) next.add("overlapping_queries", 1);
    active = next;
  }

  public static synchronized void finish(String id, Map<String, Object> fields) {
    Sample sample = active;
    if (sample == null || !sample.id.equals(id)) return;
    active = null;
    fields.put("paper_probe_version", 1);
    fields.put("paper_process_allocated_bytes", ALLOCATION.getTotalThreadAllocatedBytes() - sample.allocatedBytes);
    fields.put("paper_process_gc_ms", gcMillis() - sample.gcMillis);
    fields.put("paper_process_gc_count", gcCount() - sample.gcCount);
    fields.put("paper_process_cpu_ns", processCpuNanos() - sample.cpuNanos);
    fields.put("paper_process_compilation_ms",
        ManagementFactory.getCompilationMXBean().getTotalCompilationTime() - sample.compilationMillis);
    sample.counts.forEach((k, v) -> fields.put("paper_" + k, v.sum()));
  }

  private static long gcMillis() {
    return ManagementFactory.getGarbageCollectorMXBeans().stream()
        .mapToLong(bean -> bean.getCollectionTime()).sum();
  }

  private static long gcCount() {
    return ManagementFactory.getGarbageCollectorMXBeans().stream()
        .mapToLong(bean -> bean.getCollectionCount()).sum();
  }

  private static long processCpuNanos() {
    return ((com.sun.management.OperatingSystemMXBean) ManagementFactory.getOperatingSystemMXBean())
        .getProcessCpuTime();
  }

  public static void mergeBuilder(TsBlockBuilder builder) {
    MERGE_BUILDER.set(builder);
  }

  public static void clearMergeBuilder() {
    MERGE_BUILDER.remove();
  }

  /** Count coalesced value-column ranges, excluding page decoding and filter builders. */
  public static void mergeRange(Object sourceBuilder, int length) {
    Sample sample = active;
    TsBlockBuilder builder = MERGE_BUILDER.get();
    if (sample == null || builder == null) return;
    for (ColumnBuilder column : builder.getValueColumnBuilders()) {
      if (column != sourceBuilder) continue;
      sample.add("merge_value_ranges", 1);
      sample.add("merge_value_range_positions", length);
      String bucket = length < 8 ? "1_7" : length < 64 ? "8_63" : length < 512 ? "64_511"
          : length < 4096 ? "512_4095" : "4096_plus";
      sample.add("merge_value_ranges_" + bucket, 1);
      return;
    }
  }

  public static void add(String name, int n) {
    add(name, (long) n);
  }

  public static void add(String name, long n) {
    Sample sample = active;
    if (sample != null) sample.add(name, n);
  }

  public static void enter(String stage) {
    STACK.get().push(new Frame(active, stage, System.nanoTime(), new long[1]));
  }

  public static void leave() {
    var stack = STACK.get();
    Frame f = stack.pop();
    long elapsed = System.nanoTime() - f.start;
    if (f.sample != null) {
      long exclusive = elapsed - f.children[0];
      f.sample.add(f.stage + "_ns", exclusive);
      String phase = isQueryPhase(f.stage) ? f.stage : null;
      if (phase == null)
        for (Frame parent : stack) {
          if (parent.sample == f.sample && isQueryPhase(parent.stage)) {
            phase = parent.stage;
            break;
          }
        }
      if (phase != null) f.sample.add("phase_" + phase + "_ns", exclusive);
    }
    if (!stack.isEmpty()) stack.peek().children[0] += elapsed;
  }

  private static boolean isQueryPhase(String stage) {
    return stage.equals("chunk_reader") || stage.equals("series_scan") || stage.equals("operator");
  }

  public static void segment(VerifiedCompressedSegment segment) {
    Sample sample = active;
    if (sample == null) return;
    var d = segment.getDescriptor();
    String group = d.getSegmentKind().isData() ? "data" : "dependency";
    sample.add(
        group + "_authenticated_bytes",
        (long) d.getCiphertextLength() + AadEncoder.SEGMENT_AAD_SIZE);
    if (!trackDependencies) return;
    var id = java.nio.ByteBuffer.wrap(d.getFileId());
    var unit = new Unit(new UUID(id.getLong(), id.getLong()), d.getKeyEpoch(), d.getNonceCounter());
    synchronized (sample.descriptors) {
      if (sample.descriptors.add(unit))
        sample.add(group + "_encoded_bytes", segment.getPlaintext().remaining());
    }
  }

  public static void columns(TsBlock block) throws Exception {
    Sample sample = active;
    if (sample == null || !sample.memory || block == null) return;
    synchronized (sample.objects) {
      Reference<?> dead;
      while ((dead = sample.released.poll()) != null) sample.objects.remove(dead);
      var pending = new ArrayDeque<Object>();
      Collections.addAll(pending, (Object[]) block.getValueColumns());
      long bytes = 0;
      while (!pending.isEmpty()) {
        Object v = pending.pop();
        if (v instanceof Enum
            || v instanceof Class
            || !sample.objects.add(new Identity(v, sample.released))) continue;
        bytes += instrumentation.getObjectSize(v);
        Class<?> c = v.getClass();
        if (c.isArray()) {
          if (!c.getComponentType().isPrimitive())
            for (Object item : (Object[]) v) if (item != null) pending.push(item);
        } else {
          for (Class<?> parent = c;
              parent != null && parent != Object.class;
              parent = parent.getSuperclass()) {
            for (Field f : parent.getDeclaredFields()) {
              if (Modifier.isStatic(f.getModifiers()) || f.getType().isPrimitive()) continue;
              if (!f.trySetAccessible()) throw new IllegalStateException("Cannot size " + f);
              Object item = f.get(v);
              if (item != null) pending.push(item);
            }
          }
        }
      }
      sample.add("unique_value_column_bytes", bytes);
    }
  }

  /** Counts logical positions at a block boundary, only in the private diagnostic JAR. */
  public static void boundary(String name, TsBlock block) {
    Sample sample = active;
    if (sample == null || block == null) return;
    sample.add(name + "_blocks", 1);
    sample.add(name + "_rows", block.getPositionCount());
    long[] counts = new long[5];
    for (Column column : block.getValueColumns()) {
      sample.add(name + "_" + column.getClass().getSimpleName(), 1);
      countColumn(column, counts);
    }
    String[] labels = {"encoded_positions", "constant_positions", "constant_runs", "segments", "plain_positions"};
    for (int i = 0; i < labels.length; i++) sample.add(name + "_" + labels[i], counts[i]);
  }

  private static void countColumn(Column column, long[] counts) {
    if (column instanceof SegmentedColumn segmented) {
      for (int i = 0; i < segmented.getSegmentCount(); i++) countColumn(segmented.getSegment(i), counts);
      return;
    }
    counts[3]++;
    if (column instanceof RunLengthEncodedColumn || column instanceof DictionaryColumn
        || column instanceof DeltaEncodedColumn) {
      counts[0] += column.getPositionCount();
      if (column instanceof RunLengthEncodedColumn && !column.isNull(0)) {
        counts[1] += column.getPositionCount();
        counts[2]++;
      }
    } else counts[4] += column.getPositionCount();
  }
}
