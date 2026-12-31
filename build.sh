#!/usr/bin/env bash
# 一键交叉编译脚本（Linux / macOS / Windows Git Bash 均可）
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")" && pwd)"
OUT_DIR="$ROOT_DIR/build"
mkdir -p "$OUT_DIR"

# 1) 优先使用环境变量 CC（用户自定义 clang 命令）
if [ -n "${CC:-}" ]; then
    CLANG="$CC"
else
    # 2) 尝试从 ANDROID_NDK_HOME / NDK 环境变量推导 NDK clang
    NDK_DIR="${ANDROID_NDK_HOME:-${NDK:-}}"
    if [ -z "$NDK_DIR" ] && command -v ndk-build >/dev/null 2>&1; then
        NDK_DIR="$(cd "$(dirname "$(command -v ndk-build)")/.." && pwd)"
    fi
    if [ -z "$NDK_DIR" ] || [ ! -d "$NDK_DIR/toolchains/llvm/prebuilt" ]; then
        echo "未找到 Android NDK。请设置环境变量："
        echo "  export ANDROID_NDK_HOME=/path/to/android-ndk-r26d   (或 r21+)"
        echo "或直接指定编译器：CC=clang bash build.sh（需支持 --target=aarch64-linux-android24）"
        exit 1
    fi
    PRE="$(find "$NDK_DIR/toolchains/llvm/prebuilt" -maxdepth 1 -type d | grep -E 'windows|linux|darwin' | head -n 1)"
    if [ -z "$PRE" ]; then
        echo "NDK prebuilt 目录不存在：$NDK_DIR/toolchains/llvm/prebuilt"
        exit 1
    fi
    if [ -x "$PRE/bin/clang.exe" ]; then CLANG="$PRE/bin/clang.exe"
    else CLANG="$PRE/bin/clang"; fi
    if [ -z "${SYSROOT:-}" ]; then SYSROOT="$PRE/sysroot"; fi
fi

if [ -n "${SYSROOT:-}" ]; then
    SYSROOT="--sysroot=$SYSROOT"
fi

echo "编译器: $CLANG"
"$CLANG" --target=aarch64-linux-android24 ${SYSROOT:+"$SYSROOT"} \
    -O2 -Wall -fPIE -pie \
    "$ROOT_DIR/src/mtk_cmdq_root.c" \
    -o "$OUT_DIR/mtk-cmdq-root"

# 尝试 strip 减小体积（优先 NDK 自带 llvm-strip，再查 PATH）
NDK_STRIP="$(dirname "$CLANG")/llvm-strip"
if [ -x "$NDK_STRIP" ]; then NDK_STRIP="$NDK_STRIP.exe"; fi
if [ -x "$NDK_STRIP" ]; then
    "$NDK_STRIP" "$OUT_DIR/mtk-cmdq-root" 2>/dev/null || true
elif command -v llvm-strip >/dev/null 2>&1; then
    llvm-strip "$OUT_DIR/mtk-cmdq-root" 2>/dev/null || true
fi

echo "编译成功: $OUT_DIR/mtk-cmdq-root"
ls -lh "$OUT_DIR/mtk-cmdq-root"
