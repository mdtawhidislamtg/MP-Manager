package io.github.abdurazaaqmohammed.feature.dex;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import com.android.tools.smali.dexlib2.Opcodes;
import com.android.tools.smali.dexlib2.iface.ClassDef;
import com.android.tools.smali.dexlib2.writer.io.FileDataStore;
import com.android.tools.smali.dexlib2.writer.pool.DexPool;
import com.android.tools.smali.smali2.Smali;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.File;
import java.io.FileOutputStream;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import modder.hub.dexeditor.smali.SharedSmaliUtils;
import modder.hub.dexeditor.smali.Smali2Java;

public class JadxDecompilerEngineTest {

    @Rule
    public TemporaryFolder tempFolder = new TemporaryFolder();

    private static final String SAMPLE_SMALI_A =
            ".class public Lcom/example/Calculator;\n"
            + ".super Ljava/lang/Object;\n"
            + ".field private value:I\n"
            + ".method public constructor <init>()V\n"
            + "    .registers 1\n"
            + "    invoke-direct {p0}, Ljava/lang/Object;-><init>()V\n"
            + "    return-void\n"
            + ".end method\n"
            + ".method public static add(II)I\n"
            + "    .registers 3\n"
            + "    add-int v0, p0, p1\n"
            + "    return v0\n"
            + ".end method\n";

    private static final String SAMPLE_SMALI_B =
            ".class public Lcom/example/Greeter;\n"
            + ".super Ljava/lang/Object;\n"
            + ".method public static greet()Ljava/lang/String;\n"
            + "    .registers 1\n"
            + "    const-string v0, \"hello\"\n"
            + "    return-object v0\n"
            + ".end method\n";

    @Test
    public void smali2JavaDecompilesAndRespectsDexVersion() throws Exception {
        String java35 = Smali2Java.translate(SAMPLE_SMALI_A, 35);
        assertNotNull(java35);
        assertTrue(java35.contains("package com.example;"));
        assertTrue(java35.contains("class Calculator"));
        assertTrue(java35.contains("add("));

        String java39 = JadxDecompilerEngine.decompileSmali(SAMPLE_SMALI_A, 39);
        assertTrue(java39.contains("class Calculator"));
    }

    @Test
    public void singleClassAndDexEntryDecompilationWorkOnDexAndApkZip() throws Exception {
        File dexFile = tempFolder.newFile("classes.dex");
        ClassDef defA = Smali.assemble(SAMPLE_SMALI_A, SharedSmaliUtils.ASSEMBLE_OPTIONS, 35);
        ClassDef defB = Smali.assemble(SAMPLE_SMALI_B, SharedSmaliUtils.ASSEMBLE_OPTIONS, 35);
        DexPool pool = new DexPool(Opcodes.forDexVersion(35));
        pool.internClass(defA);
        pool.internClass(defB);
        pool.writeTo(new FileDataStore(dexFile));

        String clsJava = JadxDecompilerEngine.decompileClassFromFiles(
                Collections.singletonList(dexFile), "Lcom/example/Greeter;");
        assertTrue(clsJava.contains("class Greeter"));
        assertTrue(clsJava.contains("\"hello\""));

        File apkZip = tempFolder.newFile("sample.apk");
        try (ZipOutputStream zos = new ZipOutputStream(new FileOutputStream(apkZip))) {
            zos.putNextEntry(new ZipEntry("classes.dex"));
            zos.write(Files.readAllBytes(dexFile.toPath()));
            zos.closeEntry();
        }
        String entryJava = JadxDecompilerEngine.decompileDexEntryClass(
                apkZip, "classes.dex", "Lcom/example/Calculator;");
        assertTrue(entryJava.contains("class Calculator"));
    }

    @Test
    public void decompileAllExportsSanitizedPathsAndSupportsCancellation() throws Exception {
        File dexFile = tempFolder.newFile("multi.dex");
        DexPool pool = new DexPool(Opcodes.forDexVersion(35));
        pool.internClass(Smali.assemble(SAMPLE_SMALI_A, SharedSmaliUtils.ASSEMBLE_OPTIONS, 35));
        pool.internClass(Smali.assemble(SAMPLE_SMALI_B, SharedSmaliUtils.ASSEMBLE_OPTIONS, 35));
        pool.writeTo(new FileDataStore(dexFile));

        List<String> paths = new ArrayList<>();
        JadxDecompilerEngine.DecompileResult full = JadxDecompilerEngine.decompileAll(
                Collections.singletonList(dexFile),
                (rel, code, done, total) -> paths.add(rel),
                () -> false);
        assertFalse(full.cancelled);
        assertEquals(2, full.exportedCount);
        assertTrue(paths.contains("com/example/Calculator.java"));
        assertTrue(paths.contains("com/example/Greeter.java"));

        AtomicInteger count = new AtomicInteger();
        JadxDecompilerEngine.DecompileResult cancelled = JadxDecompilerEngine.decompileAll(
                Collections.singletonList(dexFile),
                (rel, code, done, total) -> count.incrementAndGet(),
                () -> count.get() >= 1);
        assertTrue(cancelled.cancelled);
        assertEquals(1, count.get());
    }

    @Test
    public void pathSanitizationPreventsZipSlipAndFormatsDescriptors() throws Exception {
        assertEquals("com/example/Foo.java",
                JadxDecompilerEngine.sanitizeRelativeSourcePath("Lcom/example/Foo;"));
        assertEquals("etc/passwd.java",
                JadxDecompilerEngine.sanitizeRelativeSourcePath("../../../etc/passwd"));
        assertEquals("a/b/Evil.java",
                JadxDecompilerEngine.sanitizeRelativeSourcePath("a\\..\\b\\Evil"));
        assertEquals("UnknownClass.java",
                JadxDecompilerEngine.sanitizeRelativeSourcePath("../../../"));

        File outDir = tempFolder.newFolder("out");
        File resolved = JadxDecompilerEngine.resolveSafeChild(outDir, "../../../com/foo/Test");
        assertTrue(resolved.getCanonicalPath().startsWith(outDir.getCanonicalPath() + File.separator));
        assertEquals("com.example.Foo", JadxDecompilerEngine.descriptorToDotName("Lcom/example/Foo;"));
        assertEquals("Lcom/example/Foo;", JadxDecompilerEngine.dotNameToDescriptor("com.example.Foo"));
    }

    @Test
    public void pseudoJavaFallbackIncludesSignatureFieldsMethodsAndSmali() throws Exception {
        ClassDef def = Smali.assemble(SAMPLE_SMALI_A, SharedSmaliUtils.ASSEMBLE_OPTIONS, 35);
        String fallback = JadxDecompilerEngine.buildPseudoJavaFallback(
                def, new IllegalStateException("ART plugin load unavailable"));
        assertTrue(fallback.contains("package com.example;"));
        assertTrue(fallback.contains("public class Calculator"));
        assertTrue(fallback.contains("private int value;"));
        assertTrue(fallback.contains("public static int add(int arg0, int arg1)"));
        assertTrue(fallback.contains("ART plugin load unavailable"));
        assertTrue(fallback.contains(".method public static add(II)I"));
    }
}
