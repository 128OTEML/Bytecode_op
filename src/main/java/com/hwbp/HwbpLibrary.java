package com.hwbp;

import com.hwbp.jni.HwbpNative;
import java.util.concurrent.atomic.AtomicLong;

public final class HwbpLibrary implements AutoCloseable {
    public enum Platform { WINDOWS_FULL, LINUX_FULL, MACOS_FULL, ANDROID_FULL, STUB_UNSUPPORTED }

    private static final Platform PLATFORM;
    static {
        try { NativeLoader.load(); } catch (Throwable ignore) {}
        Platform p;
        try {
            int np = HwbpNative.nPlatform();
            if      (np == 1) p = Platform.WINDOWS_FULL;
            else if (np == 2) p = Platform.LINUX_FULL;
            else if (np == 3) p = Platform.MACOS_FULL;
            else if (np == 4) p = Platform.ANDROID_FULL;
            else              p = Platform.STUB_UNSUPPORTED;
        } catch (Throwable t) {
            p = Platform.STUB_UNSUPPORTED;
        }
        PLATFORM = p;
    }

    public static Platform platform() { return PLATFORM; }
    /** 只要本平台有原生实现（Windows/Linux/macOS/Android），即视为受支持 */
    public static boolean isSupported() { return PLATFORM != Platform.STUB_UNSUPPORTED; }

    private final long h;
    private final AtomicLong veh = new AtomicLong(0);
    private long target;
    private boolean closed;

    public HwbpLibrary() {
        if (PLATFORM == Platform.STUB_UNSUPPORTED)
            throw new UnsupportedOperationException(
                    "HW breakpoint not supported on this platform: "
                    + System.getProperty("os.name") + "/" + System.getProperty("os.arch"));
        this.h = HwbpNative.nCreate();
    }

    /** 分配目标内存并武装（库内部管理内存，用户不碰 Unsafe） */
    public long armAlloc(long len) {
        ensureOpen();
        long p = HwbpNative.nAlloc(len);
        if (p == 0) throw new OutOfMemoryError("native alloc failed");
        this.target = p;
        long v = HwbpNative.nInstallVeh(h);
        veh.set(v);
        if (!HwbpNative.nArmCurrentThread(h, p, len)) {
            HwbpNative.nRemoveVeh(h, v);
            HwbpNative.nFree(p);
            throw new IllegalStateException("arm failed");
        }
        return p;
    }

    public void setExpected(byte expected, boolean lock) {
        ensureOpen();
        HwbpNative.nSetExpected(h, expected, lock);
    }

    /** 写目标字节（会触发硬件断点） */
    public void writeByte(long addr, byte v) {
        ensureOpen();
        HwbpNative.nWriteByte(addr, v);
    }

    /** 读目标字节 */
    public byte readByte(long addr) {
        ensureOpen();
        return HwbpNative.nReadByte(addr);
    }

    public int writeHits()  { ensureOpen(); return HwbpNative.nGetWriteHits(h); }
    public int revertHits() { ensureOpen(); return HwbpNative.nGetRevertHits(h); }
    public long writerRip() { ensureOpen(); return HwbpNative.nGetWriterRip(h); }
    public long nextRip()   { ensureOpen(); return HwbpNative.nGetNextRip(h); }
    public long writerRsp() { ensureOpen(); return HwbpNative.nGetWriterRsp(h); }
    public int  writerTid() { ensureOpen(); return HwbpNative.nGetWriterTid(h); }
    public int  lastValueSeen() { ensureOpen(); return HwbpNative.nGetLastValueSeen(h); }
    public boolean dr7Intact()  { ensureOpen(); return HwbpNative.nCheckDr7Intact(h); }
    public void dumpState()     { ensureOpen(); HwbpNative.nDumpState(h); }

    @Override
    public synchronized void close() {
        if (closed) return;
        closed = true;
        long v = veh.getAndSet(0);
        if (v != 0) {
            HwbpNative.nDisarmCurrentThread(h);
            HwbpNative.nRemoveVeh(h, v);
        }
        if (target != 0) { HwbpNative.nFree(target); target = 0; }
        HwbpNative.nDestroy(h);
    }

    private void ensureOpen() {
        if (closed) throw new IllegalStateException("already closed");
    }
}