CC := clang
JAVA_HOME := /d/Java/jdk-25.0.3

ifeq ($(wildcard $(JAVA_HOME)/include/jni.h),)
  $(error 找不到 jni.h，请检查 JAVA_HOME=$(JAVA_HOME))
endif

JAVAC := "$(JAVA_HOME)/bin/javac"
JAR   := "$(JAVA_HOME)/bin/jar"
JAVA  := "$(JAVA_HOME)/bin/java"

CFLAGS  := -O2 -Wall -Wextra \
           -I"$(JAVA_HOME)/include" \
           -I"$(JAVA_HOME)/include/win32" \
           -Inative/common -Inative/windows
LDFLAGS := -shared -Wl,--out-implib,libjni_op.a

NATIVE_DIR := build/native/x86_64
CLASSES    := build/classes
TARGET_JAR := build/libs/hwbp-library-1.0.0.jar

# 库源（带包）
LIB_SRCS := $(shell find src/main/java -name '*.java')
# 测试/示例源（默认包，可选）
TEST_SRCS := $(wildcard Test.java)

# 四端 native 源：Windows 端用 VEH+DR7；common 为 JNI 桥 + 共享日志
WIN_SRCS := native/common/jni_op.c native/common/hw_bp_log.c native/windows/hw_bp_win.c native/windows/hw_bp_win.S

.PHONY: all native jar run clean

all: native jar

native:
	@mkdir -p $(NATIVE_DIR)
	$(CC) $(CFLAGS) -o $(NATIVE_DIR)/jni_op.dll \
	      $(WIN_SRCS) $(LDFLAGS)

jar: native
	@mkdir -p $(CLASSES)/native/x86_64 build/libs
	$(JAVAC) -encoding UTF-8 -d $(CLASSES) $(LIB_SRCS)
	$(JAVAC) -encoding UTF-8 -cp $(CLASSES) -d $(CLASSES) $(TEST_SRCS)
	cp $(NATIVE_DIR)/jni_op.dll $(CLASSES)/native/x86_64/
	$(JAR) cf $(TARGET_JAR) -C $(CLASSES) .

run: jar
	$(JAVA) -cp $(TARGET_JAR) Test

clean:
	rm -rf build *.o *.dll *.a *.class
