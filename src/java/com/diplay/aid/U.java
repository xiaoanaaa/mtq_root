// SPDX-License-Identifier: Apache-2.0
package com.diplay.aid;

import android.content.pm.VersionedPackage;
import android.os.Binder;
import android.os.Parcel;

import java.io.File;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

/**
 * 方案一核心：在 root app_process 内通过 Binder 直连 IPackageManager.deletePackageVersioned。
 * 不使用 pm uninstall（部分车机 pm 走 shellCommand + LocalIntentReceiver 永久等待回调并泄漏 binder 线程）。
 * 白名单临时替换由外层 C 负责，这里只做纯 AIDL 调用。
 */
public class U {
    static final CountDownLatch LATCH = new CountDownLatch(1);
    static volatile int cbCode = -99999;
    static volatile String cbMsg = "";

    static class ObsBinder extends Binder {
        @Override
        protected boolean onTransact(int code, Parcel data, Parcel reply, int flags) {
            try {
                try { data.enforceInterface("android.content.pm.IPackageDeleteObserver2"); } catch (Throwable ignored) {}
                data.readString(); // packageName
                cbCode = data.readInt();
                try { cbMsg = data.readString(); } catch (Throwable ignored) {}
            } catch (Throwable ignored) {}
            try { if (reply != null) reply.writeNoException(); } catch (Throwable ignored) {}
            LATCH.countDown();
            return true;
        }
    }

    static int countAppDirs(String pkg) {
        int n = 0;
        try {
            File[] fs = new File("/data/app").listFiles();
            if (fs != null) {
                for (File f : fs) {
                    String nm = f.getName();
                    if (nm.equals(pkg) || nm.startsWith(pkg + "-")) n++;
                }
            }
        } catch (Throwable ignored) {}
        return n;
    }

    public static void main(String[] args) {
        String pkg = (args != null && args.length > 0) ? args[0] : "";
        boolean ok = false;
        try {
            Class<?> smCls = Class.forName("android.os.ServiceManager");
            Object raw = smCls.getMethod("getService", String.class).invoke(null, "package");
            Class<?> stubCls = Class.forName("android.content.pm.IPackageManager$Stub");
            Object pm = stubCls.getMethod("asInterface", Class.forName("android.os.IBinder")).invoke(null, raw);

            Method target = null;
            for (Method m : pm.getClass().getMethods()) {
                if ("deletePackageVersioned".equals(m.getName())) { target = m; break; }
            }
            if (target == null) {
                System.out.println("RESULT=0");
                System.out.flush();
                System.exit(1);
            }

            final ObsBinder ob = new ObsBinder();
            Class<?>[] pt = target.getParameterTypes();
            Object[] pa = new Object[pt.length];
            for (int i = 0; i < pt.length; i++) {
                Class<?> c = pt[i];
                if (c == VersionedPackage.class || c.getName().contains("VersionedPackage")) {
                    // 注意：-1L 是「不指定版本」哨兵，传 0L 会被判版本不符返回 -1
                    pa[i] = new VersionedPackage(pkg, -1L);
                } else if (c == String.class) {
                    pa[i] = null;
                } else if (c == int.class) {
                    pa[i] = Integer.valueOf(0);
                } else if (c.isInterface() && c.getName().contains("IPackageDelete")) {
                    ClassLoader cl = c.getClassLoader() != null ? c.getClassLoader() : U.class.getClassLoader();
                    pa[i] = Proxy.newProxyInstance(cl, new Class<?>[]{c}, new InvocationHandler() {
                        public Object invoke(Object pr, Method m, Object[] a) {
                            String n = m.getName();
                            if ("asBinder".equals(n)) return ob;
                            if ("hashCode".equals(n)) return Integer.valueOf(1);
                            if ("equals".equals(n)) return Boolean.FALSE;
                            if ("toString".equals(n)) return "Obs";
                            return null;
                        }
                    });
                }
            }

            target.invoke(pm, pa);
            boolean got = LATCH.await(12, TimeUnit.SECONDS);
            if (got) {
                // Android O+ 的 DELETE_SUCCEEDED = 1
                ok = (cbCode == 1 || cbCode == 0);
                System.out.println("AIDL_CB code=" + cbCode);
            } else {
                ok = (countAppDirs(pkg) == 0);
                System.out.println("AIDL_CB timeout dirs_gone=" + ok);
            }
        } catch (Throwable t) {
            System.out.println("AIDL_ERR=" + t.getClass().getSimpleName());
        }
        System.out.println("RESULT=" + (ok ? "1" : "0"));
        System.out.flush();
        System.exit(ok ? 0 : 1);
    }
}
