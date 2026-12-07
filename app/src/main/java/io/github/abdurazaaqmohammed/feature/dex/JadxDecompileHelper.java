package io.github.abdurazaaqmohammed.feature.dex;

import android.app.Activity;
import android.widget.Toast;

import androidx.appcompat.app.AppCompatActivity;

import com.google.android.material.dialog.MaterialAlertDialogBuilder;

import java.io.BufferedOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import io.github.abdurazaaqmohammed.MPManager.R;
import io.github.abdurazaaqmohammed.ui.main.MainActivity;
import io.github.abdurazaaqmohammed.util.io.FileUtils;
import io.github.abdurazaaqmohammed.util.io.ProgressManager;
import io.github.abdurazaaqmohammed.util.misc.ErrorUtil;
import io.github.abdurazaaqmohammed.util.misc.AppExecutors;

public final class JadxDecompileHelper {

    private JadxDecompileHelper() {}

    public static void promptDecompileAction(Activity activity, List<File> dexFiles, File zipFile,
                                             String baseName, Runnable onBrowseJava) {
        if (activity == null || activity.isFinishing()) return;
        String[] options = {
                activity.getString(R.string.open_in_java_mode),
                activity.getString(R.string.export_as_zip),
                activity.getString(R.string.export_to_directory)
        };

        new MaterialAlertDialogBuilder(activity)
                .setTitle(activity.getString(R.string.decompile_to_java_jadx))
                .setItems(options, (dialog, which) -> {
                    dialog.dismiss();
                    if (which == 0) {
                        if (onBrowseJava != null) onBrowseJava.run();
                    } else if (which == 1) {
                        File parent = zipFile != null ? zipFile.getParentFile()
                                : (dexFiles != null && !dexFiles.isEmpty() ? dexFiles.get(0).getParentFile() : null);
                        if (parent == null) parent = android.os.Environment.getExternalStoragePublicDirectory(android.os.Environment.DIRECTORY_DOWNLOADS);
                        File targetZip = FileUtils.getUnusedFile(new File(parent, baseName + "_java.zip"));
                        exportDexFiles(activity, dexFiles, targetZip, true);
                    } else if (which == 2) {
                        File parent = zipFile != null ? zipFile.getParentFile()
                                : (dexFiles != null && !dexFiles.isEmpty() ? dexFiles.get(0).getParentFile() : null);
                        if (parent == null) parent = android.os.Environment.getExternalStoragePublicDirectory(android.os.Environment.DIRECTORY_DOWNLOADS);
                        File targetDir = FileUtils.getUnusedFile(new File(parent, baseName + "_java"));
                        exportDexFiles(activity, dexFiles, targetDir, false);
                    }
                })
                .setNegativeButton(android.R.string.cancel, null)
                .show();
    }

    public static void exportDexFiles(Activity activity, List<File> dexFiles, File target, boolean asZip) {
        if (dexFiles == null || dexFiles.isEmpty() || target == null) return;
        ProgressManager pm = (activity instanceof AppCompatActivity) ? new ProgressManager((AppCompatActivity) activity, true) : null;
        if (pm != null) {
            pm.setControllable(true);
            pm.show();
            pm.setText(activity.getString(R.string.decompiling));
        }

        AppExecutors.io().execute(() -> {
            try {
                JadxDecompilerEngine.CancellationFlag cancelled = () -> pm != null && pm.isCancelling();
                JadxDecompilerEngine.DecompileResult result;
                if (asZip) {
                    File parent = target.getParentFile();
                    if (parent != null && !parent.exists()) parent.mkdirs();
                    Set<String> addedEntries = new HashSet<>();
                    try (ZipOutputStream zos = new ZipOutputStream(new BufferedOutputStream(new FileOutputStream(target), 131072))) {
                        ZipEntry man = new ZipEntry("META-INF/MANIFEST.MF");
                        zos.putNextEntry(man);
                        zos.write("Manifest-Version: 1.0\nCreated-By: MP Manager (JADX)\n".getBytes(StandardCharsets.UTF_8));
                        zos.closeEntry();

                        result = JadxDecompilerEngine.decompileAll(dexFiles, (entryName, code, completed, total) -> {
                            if (addedEntries.add(entryName)) {
                                ZipEntry ze = new ZipEntry(entryName);
                                zos.putNextEntry(ze);
                                zos.write(code.getBytes(StandardCharsets.UTF_8));
                                zos.closeEntry();
                            }
                            if (pm != null && (completed % 15 == 0 || completed == total)) {
                                pm.setProgress(completed, total);
                            }
                        }, cancelled);
                    }
                    if (result.cancelled || result.totalClasses == 0) {
                        //noinspection ResultOfMethodCallIgnored
                        target.delete();
                    }
                } else {
                    if (!target.exists()) target.mkdirs();
                    result = JadxDecompilerEngine.decompileAll(dexFiles, (entryName, code, completed, total) -> {
                        File javaFile = JadxDecompilerEngine.resolveSafeChild(target, entryName);
                        File parent = javaFile.getParentFile();
                        if (parent != null && !parent.exists()) parent.mkdirs();
                        try (FileOutputStream fos = new FileOutputStream(javaFile)) {
                            fos.write(code.getBytes(StandardCharsets.UTF_8));
                        }
                        if (pm != null && (completed % 15 == 0 || completed == total)) {
                            pm.setProgress(completed, total);
                        }
                    }, cancelled);
                }

                if (result.cancelled) {
                    AppExecutors.runOnUiIfAlive(activity, () -> {
                        if (pm != null) pm.dismiss();
                        Toast.makeText(activity, R.string.cancelled, Toast.LENGTH_SHORT).show();
                    });
                    return;
                }
                if (result.totalClasses == 0) {
                    AppExecutors.runOnUiIfAlive(activity, () -> {
                        if (pm != null) pm.dismiss();
                        Toast.makeText(activity, R.string.dex_browser_no_classes, Toast.LENGTH_SHORT).show();
                    });
                    return;
                }

                AppExecutors.runOnUiIfAlive(activity, () -> {
                    if (pm != null) pm.dismiss();
                    Toast.makeText(activity, activity.getString(R.string.java_saved_to, target.getName()), Toast.LENGTH_LONG).show();
                    if (activity instanceof MainActivity) {
                        ((MainActivity) activity).refreshPane(true);
                    }
                });
            } catch (Exception | LinkageError e) {
                if (asZip && target.exists()) {
                    //noinspection ResultOfMethodCallIgnored
                    target.delete();
                }
                AppExecutors.runOnUiIfAlive(activity, () -> {
                    if (pm != null) pm.dismiss();
                    new ErrorUtil(activity).showError(e);
                });
            }
        });
    }
}
