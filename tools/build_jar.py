#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""把 src/java/com/diplay/aid 下的 U.java / F.java 编译成 dex jar，并生成 src/u_jar_blob.h 供 C 内嵌。

依赖：JDK（javac）与 Android SDK build-tools（d8）。
用法：
    python tools/build_jar.py [--sdk <Android SDK 路径>]
普通用户只编译 C 二进制时无需运行本脚本（仓库已附预生成的 src/u_jar_blob.h）。
"""
import argparse
import glob
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC_DIR = os.path.join(BASE, 'src', 'java')
OUT_HDR = os.path.join(BASE, 'src', 'u_jar_blob.h')


def find_sdk(arg_sdk):
    cands = [arg_sdk, os.environ.get('ANDROID_SDK_ROOT'), os.environ.get('ANDROID_HOME')]
    for c in cands:
        if c and os.path.isdir(c):
            return c
    return ''


def _ver_key(p):
    parts = os.path.basename(p).split('.')
    return tuple(int(x) if x.isdigit() else 0 for x in parts)


def find_d8_jar(sdk):
    jars = glob.glob(os.path.join(sdk, 'build-tools', '*', 'lib', 'd8.jar'))
    if not jars:
        raise SystemExit('未找到 d8.jar，请通过 --sdk 指定 Android SDK 路径')
    jars.sort(key=lambda p: _ver_key(os.path.dirname(os.path.dirname(p))))
    return jars[-1]


def find_android_jar(sdk):
    jars = glob.glob(os.path.join(sdk, 'platforms', 'android-*', 'android.jar'))
    if not jars:
        raise SystemExit('未找到 platforms/android-*/android.jar，请检查 SDK 路径')
    jars.sort(key=lambda p: _ver_key(os.path.basename(os.path.dirname(os.path.dirname(p)))[8:]))
    return jars[-1]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--sdk', default='', help='Android SDK 根目录（需含 build-tools 与 platforms/android-*/android.jar）')
    args = ap.parse_args()
    sdk = find_sdk(args.sdk)
    if not sdk:
        raise SystemExit('未找到 Android SDK，请设置 ANDROID_SDK_ROOT 或传 --sdk')
    android_jar = find_android_jar(sdk)
    d8_jar = find_d8_jar(sdk)
    tmp = tempfile.mkdtemp(prefix='mtk_ujar_')
    try:
        cls_dir = os.path.join(tmp, 'classes')
        dex_dir = os.path.join(tmp, 'dex')
        os.makedirs(cls_dir)
        os.makedirs(dex_dir)
        java_files = [os.path.join(SRC_DIR, 'com', 'diplay', 'aid', n) for n in ('U.java', 'F.java')]
        subprocess.run(['javac', '-source', '8', '-target', '8', '-encoding', 'UTF-8',
                        '-classpath', android_jar, '-d', cls_dir] + java_files, check=True)
        classes = glob.glob(os.path.join(cls_dir, '**', '*.class'), recursive=True)
        subprocess.run(['java', '-cp', d8_jar, 'com.android.tools.r8.D8',
                        '--lib', android_jar, '--min-api', '21', '--output', dex_dir] + classes, check=True)
        jar_path = os.path.join(tmp, 'u.jar')
        with zipfile.ZipFile(jar_path, 'w') as z:
            zi = zipfile.ZipInfo('classes.dex', date_time=(1980, 1, 1, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = 0o644 << 16
            with open(os.path.join(dex_dir, 'classes.dex'), 'rb') as df:
                z.writestr(zi, df.read())
        data = open(jar_path, 'rb').read()
        lines = []
        for i in range(0, len(data), 16):
            lines.append('    ' + ','.join('0x%02x' % b for b in data[i:i + 16]))
        hdr = ('// SPDX-License-Identifier: Apache-2.0\n'
               '// 由 tools/build_jar.py 自动生成（内嵌 com.diplay.aid.U / F），请勿手改。\n'
               'static const unsigned char g_ujar[] = {\n' + ',\n'.join(lines) +
               '\n};\nstatic const unsigned int g_ujar_len = %du;\n' % len(data))
        with open(OUT_HDR, 'w', encoding='utf-8') as f:
            f.write(hdr)
        print('已生成 %s（jar %d 字节）' % (OUT_HDR, len(data)))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == '__main__':
    main()
