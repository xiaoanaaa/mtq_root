# 可选 Makefile（也可直接用 bash build.sh 自动探测 NDK）
# 用法示例：make NDK=/path/to/android-ndk-r26d

TARGET      ?= aarch64-linux-android24
API_LEVEL   ?= 24

ifneq ($(NDK),)
PRE         := $(firstword $(wildcard $(NDK)/toolchains/llvm/prebuilt/*))
CC          := $(PRE)/bin/clang
STRIP       := $(PRE)/bin/llvm-strip
SYSROOT_ARG := --sysroot=$(PRE)/sysroot
else
CC          ?= clang
STRIP       ?= llvm-strip
SYSROOT_ARG ?=
endif

CFLAGS      := -O2 -Wall -fPIE -pie

.PHONY: all clean

all: build/mtk-cmdq-root

build/mtk-cmdq-root: src/mtk_cmdq_root.c src/u_jar_blob.h
	@mkdir -p build
	$(CC) --target=$(TARGET) $(SYSROOT_ARG) $(CFLAGS) $< -o $@
	-$(STRIP) $@ 2>/dev/null

jar:
	python tools/build_jar.py $(if $(SDK),--sdk $(SDK),)

clean:
	rm -rf build
