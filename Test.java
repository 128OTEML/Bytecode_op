import com.hwbp.HwbpLibrary;

public class Test {
    public static void main(String[] args) throws Exception {
        System.out.println("platform = " + HwbpLibrary.platform());
        if (!HwbpLibrary.isSupported()) {
            System.out.println("HW breakpoint not supported on this OS; stub mode.");
            return;
        }
        try (HwbpLibrary lib = new HwbpLibrary()) {
            long addr = lib.armAlloc(64);

            // 初始化目标值 0x11：武装后第一次写，会触发一次 #DB（write_hits=1）
            lib.writeByte(addr, (byte)0x11);
            Thread.sleep(50);
            System.out.printf("init: value=0x%02x writes=%d%n",
                    lib.readByte(addr), lib.writeHits());
            lib.dumpState();

            System.out.println("\n--- scenario 1: write 0x22 (expected=0x22, no lock) ---");
            lib.setExpected((byte)0x22, false);
            lib.writeByte(addr, (byte)0x22);
            Thread.sleep(50);
            System.out.printf("after: value=0x%02x writes=%d%n",
                    lib.readByte(addr), lib.writeHits());
            lib.dumpState();

            System.out.println("\n--- scenario 2: lock 0x22, attempt write 0x11 ---");
            lib.setExpected((byte)0x22, true);
            lib.writeByte(addr, (byte)0x11);   // 应被 VEH 回滚成 0x22
            Thread.sleep(50);
            System.out.printf("after revert attempt: value=0x%02x (expect 0x22) reverts=%d%n",
                    lib.readByte(addr), lib.revertHits());
            lib.dumpState();

            System.out.println("\n--- scenario 3: DR7 ---");
            System.out.println("DR7 intact = " + lib.dr7Intact());

            System.out.printf("%nwrites=%d reverts=%d rip=0x%x tid=%d%n",
                    lib.writeHits(), lib.revertHits(),
                    lib.writerRip(), lib.writerTid());
        }
    }
}