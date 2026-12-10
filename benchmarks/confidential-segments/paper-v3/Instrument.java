// Offline bytecode instrumentation for the private benchmark distribution only.
package paper.bench;

import java.util.*;
import javassist.*;
import javassist.expr.*;

public final class Instrument {
  static final ClassPool pool = ClassPool.getDefault();
  static final String P = "paper.bench.PaperProbe.", E = "org.apache.tsfile.encrypt.segment.";
  static final String DB = "org.apache.iotdb.db.";
  static final Set<CtClass> changed = new LinkedHashSet<>();

  static CtClass target(String name) throws Exception {
    CtClass c = pool.get(name);
    changed.add(c);
    return c;
  }

  static void stage(String name, String method, String label) throws Exception {
    CtMethod[] methods = target(name).getDeclaredMethods(method);
    if (methods.length == 0) throw new NoSuchMethodException(name + "." + method);
    for (CtMethod m : methods) {
      m.insertBefore("{" + P + "enter(\"" + label + "\");}");
      m.insertAfter("{" + P + "leave();}", true);
    }
  }

  public static void main(String[] args) throws Exception {
    String security = DB + "storageengine.dataregion.security.ConfidentialQueryMetrics";
    target(security + "Service").getDeclaredMethod("register").insertAfter(P + "begin($1,$3);");
    target(security)
        .getDeclaredMethod("snapshot")
        .insertAfter(P + "finish(this.serverQueryId,$_);");
    String reader = "org.apache.tsfile.read.";
    stage(reader + "reader.LocalTsFileInput", "read", "storage_read");
    for (var m : target(reader + "reader.LocalTsFileInput").getDeclaredMethods("read"))
      m.insertAfter("if ($_ > 0) " + P + "add(\"storage_bytes\", $_);");
    for (String m : List.of("loadAuthenticatedPrefix", "loadAuthenticatedMetadataSize"))
      stage(reader + "TsFileSequenceReader", m, "metadata");
    stage(E + "AuthenticatedSegmentContainerCodec", "openDirectory", "metadata");
    stage(E + "AuthenticatedFileManifest", "verifyPage", "metadata");
    stage(E + "AuthenticatedSegmentSelector", "select", "selection");
    stage(E + "AuthenticatedSegmentCodec", "open", "payload_open");
    for (String codec : List.of("LZ4", "Snappy", "GZIP", "Zstd", "LZMA2"))
      stage(
          "org.apache.tsfile.compress.IUnCompressor$" + codec + "UnCompressor",
          "uncompress",
          "outer_decompression");
    stage(E + "SegmentCompressionFrame", "open", "outer_decompression");
    target(E + "SegmentCompressionFrame")
        .getDeclaredMethod("open")
        .insertAfter(P + "add(\"outer_frame_bytes\",$_.length);");
    for (var m : target(E + "AuthenticatedSegmentCodec").getDeclaredMethods("open")) {
      if (m.getParameterTypes().length == 2) m.insertAfter(P + "segment($_);");
    }
    target(E + "SegmentHashes")
        .getDeclaredMethod("sha256")
        .insertBefore(P + "add(\"metadata_hash_bytes\",$1.remaining());");
    for (String cls :
        List.of(
            "FileManifestCodec",
            "EpochReservationCodec",
            "CryptoHeaderCodec",
            "RootDekKeyWrap",
            "AuthenticatedModificationCodec")) {
      for (CtMethod m : target(E + cls).getDeclaredMethods())
        m.instrument(
            new ExprEditor() {
              public void edit(MethodCall call) throws CannotCompileException {
                String owner = call.getClassName(), name = call.getMethodName();
                if (owner.equals("javax.crypto.Cipher")
                    && name.equals("updateAAD")
                    && call.getSignature().equals("([B)V"))
                  call.replace(
                      "{" + P + "add(\"metadata_crypto_bytes\",$1.length); $proceed($$);}");
                if ((owner.equals("javax.crypto.Cipher") || owner.equals("javax.crypto.Mac"))
                    && name.equals("doFinal")
                    && call.getSignature().equals("([B)[B"))
                  call.replace(
                      "{" + P + "add(\"metadata_crypto_bytes\",$1.length); $_=$proceed($$);}");
              }
            });
    }
    for (String cls :
        List.of(
            "FileCryptoContext",
            "AuthenticatedSegmentCodec",
            "AuthenticatedSegmentContainerCodec",
            "RootDekKeyWrap",
            "CryptoHeaderCodec",
            "EpochReservationCodec",
            "FileManifestCodec")) {
      for (CtMethod m : target(E + cls).getDeclaredMethods())
        m.instrument(
            new ExprEditor() {
              public void edit(MethodCall call) throws CannotCompileException {
                if (!call.getClassName().equals("javax.crypto.Cipher")) return;
                if (call.getMethodName().equals("init")
                    && call.getSignature().contains("Ljava/security/spec/AlgorithmParameterSpec;"))
                  call.replace("{$proceed($$);" + P + "cipherInit($0,$1,$2,$3);}");
                else if (call.getMethodName().equals("doFinal"))
                  call.replace("{$_=$proceed($$);" + P + "cipherFinished($0);}");
              }
            });
    }
    target(reader + "TsFileSequenceReader")
        .getDeclaredMethod("auditAuthenticatedNonces")
        .instrument(
            new ExprEditor() {
              public void edit(MethodCall c) throws CannotCompileException {
                if (c.getClassName().equals(E + "SegmentDescriptor")
                    && c.getMethodName().equals("getNonceCounter"))
                  c.replace("{" + P + "geometry($0);$_=$proceed($$);}");
              }
            });
    for (String cls :
        List.of(
            "DirectoryDependency",
            "CryptoHeaderCodec",
            "AuthenticatedDirectoryCache",
            "AuthenticatedModificationCodec")) {
      for (CtMethod m : target(E + cls).getDeclaredMethods())
        m.instrument(
            new ExprEditor() {
              public void edit(MethodCall call) throws CannotCompileException {
                String owner = call.getClassName(),
                    name = call.getMethodName(),
                    signature = call.getSignature();
                if (owner.equals("java.security.MessageDigest")
                        && (name.equals("update") || name.equals("digest"))
                    || owner.equals("javax.crypto.Mac") && name.equals("update")) {
                  String size =
                      signature.startsWith("([B)")
                          ? "$1.length"
                          : signature.startsWith("(B)")
                              ? "1"
                              : signature.startsWith("(Ljava/nio/ByteBuffer;)")
                                  ? "$1.remaining()"
                                  : null;
                  if (size != null)
                    call.replace(
                        "{"
                            + P
                            + "add(\"metadata_hash_bytes\","
                            + size
                            + ");"
                            + (name.equals("digest") ? "$_=" : "")
                            + "$proceed($$);}");
                }
              }
            });
    }
    for (String c : List.of("ChunkReader", "AbstractAlignedChunkReader"))
      stage(reader + "reader.chunk." + c, "initAllPageReaders", "chunk_reader");
    stage(
        DB + "queryengine.execution.operator.source.FileLoaderUtils",
        "loadPageReaderList",
        "chunk_reader");
    String scan = DB + "queryengine.execution.operator.source.SeriesScanUtil";
    for (String m : List.of("hasNextPage", "hasNextChunk", "nextPage"))
      stage(scan, m, "series_scan");
    target(scan).getDeclaredMethod("nextPage").insertAfter(P + "columns($_);");
    var nextPage = target(scan).getDeclaredMethod("nextPage");
    nextPage.addLocalVariable("paperMerged", CtClass.booleanType);
    nextPage.insertBefore("paperMerged=this.hasCachedNextOverlappedPage;");
    nextPage.insertAfter(P + "boundary(paperMerged ? \"scan_merge_output\" : \"scan_direct_output\",$_);");
    target(scan).getDeclaredMethod("putPageReaderToMergeReader").instrument(new ExprEditor() {
      public void edit(MethodCall call) throws CannotCompileException {
        if (call.getMethodName().equals("getAllSatisfiedPageData"))
          call.replace("{$_=$proceed($$);" + P + "boundary(\"merge_input\",$_);}");
      }
    });
    target(scan).getDeclaredMethod("hasNextOverlappedPage").instrument(new ExprEditor() {
      public void edit(MethodCall call) throws CannotCompileException {
        if (call.getClassName().equals("org.apache.tsfile.read.common.block.TsBlockBuilder")
            && call.getMethodName().equals("enableSegmentedColumnBuilder"))
          call.replace("{$proceed($$);" + P + "mergeBuilder($0);}");
        else if (call.getClassName().equals("org.apache.tsfile.read.common.block.TsBlockBuilder")
            && call.getMethodName().equals("build"))
          call.replace("{$_=$proceed($$);" + P + "boundary(\"merge_output\",$_);}");
      }
    });
    target(scan).getDeclaredMethod("hasNextOverlappedPage")
        .insertAfter(P + "clearMergeBuilder();", true);
    target("org.apache.tsfile.read.common.block.column.SegmentedColumnBuilder")
        .getDeclaredMethod("pendingRange")
        .insertBefore(P + "mergeRange(this,this.pendingRangeLength);");
    target(DB + "queryengine.execution.aggregation.TreeAggregator").getDeclaredMethod("processTsBlock")
        .insertBefore(P + "boundary(\"aggregate_input\",$1);");
    var locate =
        target("org.apache.tsfile.read.common.block.column.SegmentedColumn$Cursor")
            .getDeclaredMethod("locate");
    locate.addLocalVariable("paperPreviousSteps", CtClass.longType);
    locate.insertBefore("paperPreviousSteps=this.traversalSteps;");
    locate.insertAfter(
        "{"
            + P
            + "add(\"cursor_lookups\",1);"
            + P
            + "add(\"cursor_traversal_steps\",this.traversalSteps-paperPreviousSteps);}");
    for (String m :
        List.of("processTsBlock", "processTsBlocks", "processStatistics", "outputResult"))
      stage(DB + "queryengine.execution.aggregation.TreeAggregator", m, "operator");
    stage(
        "org.apache.tsfile.encoding.segment.AuthenticatedEncodingPageCodec",
        "openColumns",
        "column_adaptation");
    for (var c : changed) c.writeFile(args[0]);
  }
}
