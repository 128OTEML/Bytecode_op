package com.hwbp.jni;

public final class HwbpNative {
    private HwbpNative() {}

    public static native int  nPlatform();
    public static native long nCreate();
    public static native void nDestroy(long h);

    public static native long nInstallVeh(long h);
    public static native void nRemoveVeh(long h, long veh);
    public static native boolean nArmCurrentThread(long h, long addr, long len);
    public static native boolean nDisarmCurrentThread(long h);
    public static native void nSetExpected(long h, byte expected, boolean lock);

    public static native long nAlloc(long len);
    public static native void nFree(long p);

    public static native void nWriteByte(long p, byte v);
    public static native byte nReadByte(long p);

    public static native int  nGetWriteHits(long h);
    public static native int  nGetRevertHits(long h);
    public static native long nGetWriterRip(long h);
    public static native long nGetNextRip(long h);
    public static native long nGetWriterRsp(long h);
    public static native int  nGetWriterTid(long h);
    public static native int  nGetLastValueSeen(long h);
    public static native boolean nCheckDr7Intact(long h);
    public static native void nDumpState(long h);
}