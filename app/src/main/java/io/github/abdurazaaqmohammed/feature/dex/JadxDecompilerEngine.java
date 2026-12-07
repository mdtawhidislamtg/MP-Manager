/*
 * This file is part of MP Manager.
 *
 * MP Manager is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * Adapted JADX ART-safety, resource management, path sanitization, and
 * dexlib2 fallback patterns from OpenManager (GPL-3.0, uamo11/OpenManager).
 */
package io.github.abdurazaaqmohammed.feature.dex;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import com.android.tools.smali.dexlib2.AccessFlags;
import com.android.tools.smali.dexlib2.DexFileFactory;
import com.android.tools.smali.dexlib2.Opcodes;
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile;
import com.android.tools.smali.dexlib2.iface.ClassDef;
import com.android.tools.smali.dexlib2.iface.Field;
import com.android.tools.smali.dexlib2.iface.Method;
import com.android.tools.smali.dexlib2.iface.MethodParameter;
import com.android.tools.smali.dexlib2.iface.MultiDexContainer;
import com.android.tools.smali.dexlib2.writer.io.FileDataStore;
import com.android.tools.smali.dexlib2.writer.pool.DexPool;
import com.android.tools.smali.smali2.Smali;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CancellationException;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

import jadx.api.JadxArgs;
import jadx.api.JadxDecompiler;
import jadx.api.JavaClass;
import jadx.api.impl.NoOpCodeCache;
import jadx.api.impl.SimpleCodeWriter;
import jadx.api.plugins.input.data.ILoadResult;
import jadx.plugins.input.dex.DexInputPlugin;
import modder.hub.dexeditor.smali.SharedSmaliUtils;

/**
 * Shared JADX decompilation engine configured for safe on-device Android execution.
 *
 * <p>Uses single-threaded execution, {@link NoOpCodeCache}, and {@link SimpleCodeWriter} to
 * bound memory on Android devices, guarantees {@link JadxDecompiler#close()}, recovers if Android
 * ART's {@code ServiceLoader} strips or fails to discover {@link DexInputPlugin}, sanitizes
 * exported archive paths against Zip Slip / path traversal, and falls back to structured
 * Dexlib2 / Baksmali pseudo-Java output if JADX cannot decompile an input.</p>
 */
public final class JadxDecompilerEngine {

    public interface ExportVisitor {
        void onClassDecompiled(@NonNull String sanitizedRelativePath,
                               @NonNull String javaSource,
                               int completed,
                               int total) throws IOException;
    }

    public interface CancellationFlag {
        boolean isCancelled();
    }

    public static final class DecompileResult {
        public final int totalClasses;
        public final int exportedCount;
        public final int errorCount;
        public final boolean cancelled;

        public DecompileResult(int totalClasses, int exportedCount, int errorCount, boolean cancelled) {
            this.totalClasses = totalClasses;
            this.exportedCount = exportedCount;
            this.errorCount = errorCount;
            this.cancelled = cancelled;
        }
    }

    private JadxDecompilerEngine() {
    }

    @NonNull
    public static JadxArgs createAndroidSafeArgs(@NonNull List<File> inputFiles, boolean skipResources) {
        JadxArgs args = new JadxArgs();
        args.setInputFiles(new ArrayList<>(inputFiles));
        args.setSkipResources(skipResources);
        args.setShowInconsistentCode(true);
        args.setThreadsCount(1);
        args.setCodeCache(NoOpCodeCache.INSTANCE);
        args.setCodeWriterProvider(SimpleCodeWriter::new);
        return args;
    }

    @NonNull
    public static JadxDecompiler openDecompiler(@NonNull List<File> inputFiles, boolean skipResources) {
        JadxArgs args = createAndroidSafeArgs(inputFiles, skipResources);
        JadxDecompiler decompiler = new JadxDecompiler(args);
        try {
            decompiler.load();
            if (!inputFiles.isEmpty()
                    && decompiler.getClasses().isEmpty()
                    && decompiler.getPluginManager().getInputPlugins().isEmpty()) {
                ILoadResult directLoad = loadWithDexInputPlugin(inputFiles);
                if (directLoad != null && !directLoad.isEmpty()) {
                    closeQuietly(decompiler);
                    JadxArgs emptyArgs = createAndroidSafeArgs(Collections.emptyList(), skipResources);
                    JadxDecompiler fallback = new JadxDecompiler(emptyArgs);
                    fallback.addCustomLoad(directLoad);
                    fallback.load();
                    return fallback;
                }
            }
            return decompiler;
        } catch (RuntimeException | LinkageError loadFailure) {
            closeQuietly(decompiler);
            ILoadResult directLoad = loadWithDexInputPlugin(inputFiles);
            if (directLoad != null && !directLoad.isEmpty()) {
                JadxArgs emptyArgs = createAndroidSafeArgs(Collections.emptyList(), skipResources);
                JadxDecompiler recovered = new JadxDecompiler(emptyArgs);
                try {
                    recovered.addCustomLoad(directLoad);
                    recovered.load();
                    return recovered;
                } catch (RuntimeException | LinkageError ignored) {
                    closeQuietly(recovered);
                }
            }
            throw loadFailure;
        }
    }

    @Nullable
    private static ILoadResult loadWithDexInputPlugin(@NonNull List<File> inputFiles) {
        if (inputFiles.isEmpty()) return null;
        try {
            List<Path> paths = new ArrayList<>(inputFiles.size());
            for (File f : inputFiles) {
                if (f != null && f.exists()) {
                    paths.add(f.toPath());
                }
            }
            if (paths.isEmpty()) return null;
            return new DexInputPlugin().loadFiles(paths);
        } catch (Throwable ignored) {
            return null;
        }
    }

    @NonNull
    public static DecompileResult decompileAll(@NonNull List<File> inputFiles,
                                             @NonNull ExportVisitor visitor,
                                             @Nullable CancellationFlag cancellation) throws IOException {
        if (inputFiles == null || inputFiles.isEmpty()) {
            return new DecompileResult(0, 0, 0, false);
        }
        try (JadxDecompiler decompiler = openDecompiler(inputFiles, true)) {
            List<JavaClass> classes = decompiler.getClasses();
            int total = classes.size();
            int exported = 0;
            int errors = 0;
            for (int i = 0; i < total; i++) {
                if (cancellation != null && cancellation.isCancelled()) {
                    return new DecompileResult(total, exported, errors, true);
                }
                JavaClass cls = classes.get(i);
                String relPath = sanitizeRelativeSourcePath(cls.getFullName());
                String code;
                try {
                    cls.decompile();
                    code = cls.getCode();
                } catch (Exception | LinkageError e) {
                    errors++;
                    code = "// Failed to decompile " + cls.getFullName() + ": " + e.getMessage() + "\n";
                }
                if (code == null || code.isEmpty()) {
                    code = "// Empty output for " + cls.getFullName() + "\n";
                }
                visitor.onClassDecompiled(relPath, code, i + 1, total);
                exported++;
            }
            return new DecompileResult(total, exported, errors, false);
        } catch (CancellationException e) {
            return new DecompileResult(0, 0, 0, true);
        }
    }

    @NonNull
    public static String decompileSmali(@NonNull String smali, int dexVersion) throws Exception {
        ClassDef classDef = Smali.assemble(smali, SharedSmaliUtils.ASSEMBLE_OPTIONS, dexVersion);
        if (classDef == null) {
            throw new IllegalArgumentException("Assembling smali produced no class definition");
        }
        return decompileClassDef(classDef, dexVersion);
    }

    @NonNull
    public static String decompileClassDef(@NonNull ClassDef classDef, int dexVersion) throws Exception {
        Opcodes opcodes = dexVersion > 0 ? Opcodes.forDexVersion(dexVersion) : Opcodes.getDefault();
        File tmp = File.createTempFile("mp_smali2java_", ".dex");
        try {
            DexPool pool = new DexPool(opcodes);
            pool.internClass(classDef);
            pool.writeTo(new FileDataStore(tmp));

            Throwable jadxFailure = null;
            try (JadxDecompiler decompiler = openDecompiler(Collections.singletonList(tmp), true)) {
                JavaClass match = findClass(decompiler, classDef.getType());
                if (match == null && !decompiler.getClasses().isEmpty()) {
                    match = decompiler.getClasses().get(0);
                }
                if (match != null) {
                    match.decompile();
                    String code = match.getCode();
                    if (code != null && !code.trim().isEmpty()) {
                        return code;
                    }
                }
            } catch (Throwable t) {
                jadxFailure = t;
            }
            return buildPseudoJavaFallback(classDef, jadxFailure);
        } finally {
            //noinspection ResultOfMethodCallIgnored
            tmp.delete();
        }
    }

    @NonNull
    public static String decompileClassFromFiles(@NonNull List<File> inputFiles,
                                                 @NonNull String classDescriptorOrDotName) throws IOException {
        if (inputFiles.isEmpty()) {
            throw new IOException("No DEX or APK input files provided");
        }
        Throwable jadxFailure = null;
        try (JadxDecompiler decompiler = openDecompiler(inputFiles, true)) {
            JavaClass match = findClass(decompiler, classDescriptorOrDotName);
            if (match != null) {
                match.decompile();
                String code = match.getCode();
                if (code != null && !code.trim().isEmpty()) {
                    return code;
                }
            }
        } catch (Throwable t) {
            jadxFailure = t;
        }
        String fallback = tryPseudoJavaFromFiles(inputFiles, classDescriptorOrDotName, jadxFailure);
        if (fallback != null) {
            return fallback;
        }
        if (jadxFailure != null) {
            throw new IOException("JADX failed to decompile " + classDescriptorOrDotName + ": " + jadxFailure.getMessage(), jadxFailure);
        }
        return "// Class not found: " + classDescriptorOrDotName + "\n";
    }

    @NonNull
    public static String decompileDexEntryClass(@NonNull File containerOrDexFile,
                                                @Nullable String dexEntryName,
                                                @NonNull String classDescriptorOrDotName) throws IOException {
        if (dexEntryName == null || dexEntryName.isEmpty() || !isArchiveName(containerOrDexFile.getName())) {
            return decompileClassFromFiles(Collections.singletonList(containerOrDexFile), classDescriptorOrDotName);
        }

        byte[] dexBytes = readZipEntryBytes(containerOrDexFile, dexEntryName);
        if (dexBytes == null) {
            return decompileClassFromFiles(Collections.singletonList(containerOrDexFile), classDescriptorOrDotName);
        }
        return decompileDexBytesClass(dexBytes, dexEntryName, classDescriptorOrDotName);
    }

    @NonNull
    public static String decompileDexBytesClass(@NonNull byte[] dexBytes,
                                                @NonNull String entryLabel,
                                                @NonNull String classDescriptorOrDotName) throws IOException {
        Throwable jadxFailure = null;
        try {
            ILoadResult directLoad = new DexInputPlugin().loadDex(dexBytes, entryLabel);
            JadxArgs emptyArgs = createAndroidSafeArgs(Collections.emptyList(), true);
            try (JadxDecompiler decompiler = new JadxDecompiler(emptyArgs)) {
                decompiler.addCustomLoad(directLoad);
                decompiler.load();
                JavaClass match = findClass(decompiler, classDescriptorOrDotName);
                if (match != null) {
                    match.decompile();
                    String code = match.getCode();
                    if (code != null && !code.trim().isEmpty()) {
                        return code;
                    }
                }
            }
        } catch (Throwable t) {
            jadxFailure = t;
        }

        File tmp = File.createTempFile("mp_dex_entry_", ".dex");
        try {
            java.nio.file.Files.write(tmp.toPath(), dexBytes);
            try (JadxDecompiler decompiler = openDecompiler(Collections.singletonList(tmp), true)) {
                JavaClass match = findClass(decompiler, classDescriptorOrDotName);
                if (match != null) {
                    match.decompile();
                    String code = match.getCode();
                    if (code != null && !code.trim().isEmpty()) {
                        return code;
                    }
                }
            } catch (Throwable t) {
                if (jadxFailure == null) jadxFailure = t;
            }
            String fallback = tryPseudoJavaFromFiles(Collections.singletonList(tmp), classDescriptorOrDotName, jadxFailure);
            if (fallback != null) {
                return fallback;
            }
        } finally {
            //noinspection ResultOfMethodCallIgnored
            tmp.delete();
        }
        if (jadxFailure != null) {
            throw new IOException("JADX failed to decompile " + classDescriptorOrDotName + ": " + jadxFailure.getMessage(), jadxFailure);
        }
        return "// Class not found: " + classDescriptorOrDotName + "\n";
    }

    @Nullable
    public static JavaClass findClass(@NonNull JadxDecompiler decompiler, @NonNull String descriptorOrDotName) {
        String dotName = descriptorToDotName(descriptorOrDotName);
        if (dotName.isEmpty()) return null;

        JavaClass direct = decompiler.searchJavaClassOrItsParentByOrigFullName(dotName);
        if (direct != null) return direct;

        for (JavaClass cls : decompiler.getClassesWithInners()) {
            if (dotName.equals(cls.getFullName()) || dotName.equals(cls.getRawName())) {
                return cls;
            }
        }
        for (JavaClass cls : decompiler.getClasses()) {
            if (dotName.equals(cls.getFullName()) || dotName.equals(cls.getRawName())) {
                return cls;
            }
        }
        int dollar = dotName.indexOf('$');
        if (dollar > 0) {
            String outerDot = dotName.substring(0, dollar);
            return decompiler.searchJavaClassOrItsParentByOrigFullName(outerDot);
        }
        return null;
    }

    /**
     * Converts raw descriptor or dot-separated class name into a safe relative archive path ending in
     * {@code .java}, stripping path traversal segments ({@code ..}, {@code .}) and backslashes.
     */
    @NonNull
    public static String sanitizeRelativeSourcePath(@Nullable String rawClassName) {
        if (rawClassName == null || rawClassName.trim().isEmpty()) {
            return "UnknownClass.java";
        }
        String normalized = descriptorToDotName(rawClassName.trim());
        String suffixless = normalized.endsWith(".java")
                ? normalized.substring(0, normalized.length() - 5)
                : normalized;

        String replaced = suffixless.replace('\\', '/').replace('.', '/');
        String[] rawSegments = replaced.split("/");
        List<String> safeSegments = new ArrayList<>(rawSegments.length);
        for (String seg : rawSegments) {
            if (seg == null) continue;
            String clean = sanitizeSegment(seg);
            if (clean.isEmpty() || ".".equals(clean) || "..".equals(clean)) {
                continue;
            }
            safeSegments.add(clean);
        }
        if (safeSegments.isEmpty()) {
            return "UnknownClass.java";
        }
        return String.join("/", safeSegments) + ".java";
    }

    /**
     * Resolves {@code relativePath} strictly inside {@code targetDir}, guarding against Zip Slip /
     * directory traversal.
     */
    @NonNull
    public static File resolveSafeChild(@NonNull File targetDir, @NonNull String rawRelativePath) throws IOException {
        String safeRel = sanitizeRelativeSourcePath(rawRelativePath);
        File rootCanonical = targetDir.getCanonicalFile();
        File resolved = new File(rootCanonical, safeRel).getCanonicalFile();
        String rootPath = rootCanonical.getPath();
        String prefix = rootPath.endsWith(File.separator) ? rootPath : rootPath + File.separator;
        if (!resolved.getPath().startsWith(prefix)) {
            throw new IOException("Blocked unsafe output path: " + rawRelativePath);
        }
        return resolved;
    }

    @NonNull
    public static String descriptorToDotName(@Nullable String name) {
        if (name == null) return "";
        String s = name.trim();
        if (s.startsWith("L") && s.endsWith(";") && s.length() > 2) {
            s = s.substring(1, s.length() - 1);
        }
        return s.replace('/', '.');
    }

    @NonNull
    public static String dotNameToDescriptor(@Nullable String name) {
        if (name == null) return "";
        String s = name.trim();
        if (s.startsWith("L") && s.endsWith(";")) return s;
        return "L" + s.replace('.', '/') + ";";
    }

    @NonNull
    public static String buildPseudoJavaFallback(@NonNull ClassDef classDef, @Nullable Throwable cause) {
        StringBuilder sb = new StringBuilder();
        String dotName = descriptorToDotName(classDef.getType());
        int lastDot = dotName.lastIndexOf('.');
        String pkg = lastDot > 0 ? dotName.substring(0, lastDot) : "";
        String simpleName = lastDot >= 0 ? dotName.substring(lastDot + 1) : dotName;

        sb.append("// Fallback structured view (JADX could not cleanly decompile this class)\n");
        if (cause != null && cause.getMessage() != null) {
            sb.append("// Reason: ").append(cause.getMessage().replace('\n', ' ')).append('\n');
        }
        if (!pkg.isEmpty()) {
            sb.append("package ").append(pkg).append(";\n\n");
        }

        String classMods = AccessFlags.formatAccessFlagsForClass(classDef.getAccessFlags());
        if (!classMods.isEmpty()) {
            sb.append(classMods).append(' ');
        }
        boolean isInterface = AccessFlags.INTERFACE.isSet(classDef.getAccessFlags());
        boolean isEnum = AccessFlags.ENUM.isSet(classDef.getAccessFlags());
        sb.append(isEnum ? "enum " : isInterface ? "interface " : "class ").append(simpleName);

        String superType = classDef.getSuperclass();
        if (superType != null && !"Ljava/lang/Object;".equals(superType) && !isInterface) {
            sb.append(" extends ").append(formatTypeName(superType));
        }
        List<String> ifaces = classDef.getInterfaces();
        if (ifaces != null && !ifaces.isEmpty()) {
            sb.append(isInterface ? " extends " : " implements ");
            for (int i = 0; i < ifaces.size(); i++) {
                if (i > 0) sb.append(", ");
                sb.append(formatTypeName(ifaces.get(i)));
            }
        }
        sb.append(" {\n\n");

        for (Field field : classDef.getFields()) {
            sb.append("    ");
            String mods = AccessFlags.formatAccessFlagsForField(field.getAccessFlags());
            if (!mods.isEmpty()) sb.append(mods).append(' ');
            sb.append(formatTypeName(field.getType())).append(' ').append(field.getName()).append(";\n");
        }
        if (classDef.getFields().iterator().hasNext()) {
            sb.append('\n');
        }

        for (Method method : classDef.getMethods()) {
            sb.append("    ");
            String mods = AccessFlags.formatAccessFlagsForMethod(method.getAccessFlags());
            if (!mods.isEmpty()) sb.append(mods).append(' ');
            sb.append(formatTypeName(method.getReturnType())).append(' ').append(method.getName()).append('(');
            List<? extends MethodParameter> params = method.getParameters();
            for (int i = 0; i < params.size(); i++) {
                if (i > 0) sb.append(", ");
                MethodParameter p = params.get(i);
                String pName = p.getName();
                sb.append(formatTypeName(p.getType())).append(' ')
                        .append(pName != null && !pName.isEmpty() ? pName : "arg" + i);
            }
            if (AccessFlags.ABSTRACT.isSet(method.getAccessFlags()) || AccessFlags.NATIVE.isSet(method.getAccessFlags())) {
                sb.append(");\n\n");
            } else {
                sb.append(") {\n        // Bytecode body preserved in Smali section below\n    }\n\n");
            }
        }
        sb.append("}\n\n/*\n");
        try {
            sb.append(SharedSmaliUtils.disassembleClass(classDef));
        } catch (Exception e) {
            sb.append("Smali disassembly unavailable: ").append(e.getMessage());
        }
        sb.append("\n*/\n");
        return sb.toString();
    }

    @Nullable
    private static String tryPseudoJavaFromFiles(@NonNull List<File> inputFiles,
                                                 @NonNull String descriptorOrDotName,
                                                 @Nullable Throwable cause) {
        String targetDesc = dotNameToDescriptor(descriptorToDotName(descriptorOrDotName));
        for (File file : inputFiles) {
            if (file == null || !file.isFile()) continue;
            try {
                if (isArchiveName(file.getName())) {
                    MultiDexContainer<? extends DexBackedDexFile> container = DexFileFactory.loadDexContainer(file, null);
                    for (String entryName : container.getDexEntryNames()) {
                        MultiDexContainer.DexEntry<? extends DexBackedDexFile> entry = container.getEntry(entryName);
                        if (entry == null) continue;
                        ClassDef match = findClassDef(entry.getDexFile(), targetDesc);
                        if (match != null) {
                            return buildPseudoJavaFallback(match, cause);
                        }
                    }
                } else {
                    DexBackedDexFile dex = DexFileFactory.loadDexFile(file, null);
                    ClassDef match = findClassDef(dex, targetDesc);
                    if (match != null) {
                        return buildPseudoJavaFallback(match, cause);
                    }
                }
            } catch (Throwable ignored) {
            }
        }
        return null;
    }

    @Nullable
    private static ClassDef findClassDef(@NonNull DexBackedDexFile dex, @NonNull String descriptor) {
        for (ClassDef def : dex.getClasses()) {
            if (descriptor.equals(def.getType())) {
                return def;
            }
        }
        return null;
    }

    @NonNull
    public static String formatTypeName(@Nullable String descriptor) {
        if (descriptor == null || descriptor.isEmpty()) return "void";
        int arrayDim = 0;
        int idx = 0;
        while (idx < descriptor.length() && descriptor.charAt(idx) == '[') {
            arrayDim++;
            idx++;
        }
        String base;
        if (idx >= descriptor.length()) {
            base = descriptor;
        } else {
            char c = descriptor.charAt(idx);
            base = switch (c) {
                case 'V' -> "void";
                case 'Z' -> "boolean";
                case 'B' -> "byte";
                case 'S' -> "short";
                case 'C' -> "char";
                case 'I' -> "int";
                case 'J' -> "long";
                case 'F' -> "float";
                case 'D' -> "double";
                case 'L' -> descriptorToDotName(descriptor.substring(idx));
                default -> descriptor.substring(idx);
            };
        }
        if (arrayDim == 0) return base;
        StringBuilder sb = new StringBuilder(base);
        for (int i = 0; i < arrayDim; i++) sb.append("[]");
        return sb.toString();
    }

    @NonNull
    private static String sanitizeSegment(@NonNull String segment) {
        StringBuilder sb = new StringBuilder(segment.length());
        for (int i = 0; i < segment.length(); i++) {
            char c = segment.charAt(i);
            if (c == '\0' || c == ':' || c == '*' || c == '?' || c == '"' || c == '<' || c == '>' || c == '|') {
                sb.append('_');
            } else {
                sb.append(c);
            }
        }
        return sb.toString().trim();
    }

    @Nullable
    private static byte[] readZipEntryBytes(@NonNull File zipFile, @NonNull String entryName) {
        try (ZipFile zf = new ZipFile(zipFile)) {
            ZipEntry entry = zf.getEntry(entryName);
            if (entry == null) return null;
            try (InputStream is = zf.getInputStream(entry);
                 ByteArrayOutputStream out = new ByteArrayOutputStream()) {
                byte[] buf = new byte[8192];
                int n;
                while ((n = is.read(buf)) >= 0) {
                    out.write(buf, 0, n);
                }
                return out.toByteArray();
            }
        } catch (IOException ignored) {
            return null;
        }
    }

    private static boolean isArchiveName(@NonNull String name) {
        String lower = name.toLowerCase(java.util.Locale.ROOT);
        return lower.endsWith(".apk") || lower.endsWith(".zip") || lower.endsWith(".xapk")
                || lower.endsWith(".apkm") || lower.endsWith(".jar");
    }

    private static void closeQuietly(@Nullable JadxDecompiler decompiler) {
        if (decompiler == null) return;
        try {
            decompiler.close();
        } catch (Throwable ignored) {
        }
    }
}
