package com.hwbp;

import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.Locale;

final class NativeLoader {
    private NativeLoader() {}

    static void load() {
        String os = System.getProperty("os.name").toLowerCase(Locale.ROOT);
        String arch = System.getProperty("os.arch").toLowerCase(Locale.ROOT);
        String libName;
        if (os.contains("win"))       libName = "jni_op.dll";
        else if (os.contains("mac"))  libName = "libjni_op.dylib";
        else                          libName = "libjni_op.so";

        String res = "/native/" + archDir(arch) + "/" + libName;
        try (InputStream in = NativeLoader.class.getResourceAsStream(res)) {
            if (in == null) { System.loadLibrary("jni_op"); return; }
            Path tmp = Files.createTempFile("jni_op_", libName);
            tmp.toFile().deleteOnExit();
            Files.copy(in, tmp, StandardCopyOption.REPLACE_EXISTING);
            System.load(tmp.toAbsolutePath().toString());
        } catch (Throwable t) {
            throw new UnsatisfiedLinkError("cannot load native: " + res);
        }
    }

    private static String archDir(String a) {
        if (a.contains("64") || a.contains("amd64")) return "x86_64";
        if (a.contains("aarch64") || a.contains("arm64")) return "aarch64";
        return "x86";
    }
}