// SPDX-License-Identifier: Apache-2.0
package com.diplay.aid;

import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 方案二桌面图标清理辅助（root app_process 内运行）：
 * 1) 通过 PMS Binder 查询所有声明 CATEGORY_HOME 的桌面应用包名（不依赖 Android Context）；
 * 2) 扫描这些桌面的 databases/ 下所有 SQLite 库的所有文本可转列，匹配本次目标包或「孤儿图标行」
 *    （行里引用的包在 PMS 均已不存在）；
 * 3) 先备份 DB（含 -wal/-shm）到 <MTK_BAK_DIR 或 /data/local/tmp/.deepbak>，forceStop 桌面后按 rowid 精准删行。
 */
public class F {
    static Object oPm = null;

    static Object getPm() throws Exception {
        if (oPm != null) return oPm;
        Class<?> sm = Class.forName("android.os.ServiceManager");
        Object raw = sm.getMethod("getService", String.class).invoke(null, "package");
        oPm = Class.forName("android.content.pm.IPackageManager$Stub")
                .getMethod("asInterface", Class.forName("android.os.IBinder")).invoke(null, raw);
        return oPm;
    }

    static boolean pmInstalled(String pkg, Map<String, Boolean> cache) {
        if (cache.containsKey(pkg)) return cache.get(pkg);
        boolean installed = false;
        try {
            Object pm = getPm();
            for (Method m : pm.getClass().getMethods()) {
                if ("getPackageInfo".equals(m.getName()) && m.getParameterTypes().length == 3) {
                    Class<?>[] pt = m.getParameterTypes();
                    Object[] pa = new Object[]{pkg, Integer.valueOf(0), Integer.valueOf(0)};
                    if (pt[1] == long.class) pa[1] = Long.valueOf(0L);
                    installed = (m.invoke(pm, pa) != null);
                    break;
                }
            }
        } catch (Throwable t) {
            installed = false;
        }
        cache.put(pkg, installed);
        return installed;
    }

    static boolean isValidPkg(String s) {
        if (s == null || s.length() < 3 || s.length() > 150) return false;
        if (s.contains("..") || s.startsWith(".") || s.startsWith("-")) return false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '.')) return false;
        }
        return true;
    }

    static List<String> findLaunchers(String targetPkg) {
        List<String> out = new ArrayList<String>();
        try {
            Object pm = getPm();
            Object intent = Class.forName("android.content.Intent")
                    .getConstructor(String.class).newInstance("android.intent.action.MAIN");
            intent.getClass().getMethod("addCategory", String.class).invoke(intent, "android.intent.category.HOME");
            for (Method m : pm.getClass().getMethods()) {
                if (!"queryIntentActivities".equals(m.getName())) continue;
                Class<?>[] pt = m.getParameterTypes();
                if (pt.length != 4 || pt[0].getName() != "android.content.Intent") continue;
                Object res = m.invoke(pm, intent, null, Integer.valueOf(0), Integer.valueOf(0));
                List<?> list = null;
                if (res instanceof List) list = (List<?>) res;
                else if (res != null) {
                    try { list = (List<?>) res.getClass().getMethod("getList").invoke(res); } catch (Throwable ignored) {}
                }
                if (list != null) {
                    for (Object ri : list) {
                        if (ri == null) continue;
                        Object ai = ri.getClass().getField("activityInfo").get(ri);
                        String pkg = (String) ai.getClass().getField("packageName").get(ai);
                        if (isValidPkg(pkg) && !pkg.equals(targetPkg) && !out.contains(pkg) && out.size() < 10) out.add(pkg);
                    }
                }
                if (!out.isEmpty()) break;
            }
        } catch (Throwable ignored) {}
        return out;
    }

    static boolean safeName(String s) {
        if (s == null || s.length() == 0 || s.length() > 80) return false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_')) return false;
        }
        return true;
    }

    static boolean isTokenChar(char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '.';
    }

    static boolean hasPkgToken(String s, String pkg) {
        if (s == null || pkg == null || pkg.length() == 0) return false;
        int pl = pkg.length(), from = 0;
        while (true) {
            int i = s.indexOf(pkg, from);
            if (i < 0) return false;
            int end = i + pl;
            boolean okBefore = (i == 0) || !isTokenChar(s.charAt(i - 1));
            boolean okAfter = (end >= s.length()) || !isTokenChar(s.charAt(end));
            if (okBefore && okAfter) return true;
            from = i + 1;
        }
    }

    static final java.util.regex.Pattern P_PKG_EQ = java.util.regex.Pattern.compile("(?:package=|package:|component=)([a-zA-Z][a-zA-Z0-9_]*(?:\\.[a-zA-Z0-9_]+)+)");
    static final java.util.regex.Pattern P_CMP = java.util.regex.Pattern.compile("\\b([a-zA-Z][a-zA-Z0-9_]*(?:\\.[a-zA-Z][a-zA-Z0-9_]*)+)\\s*/\\s*[a-zA-Z0-9_.]+");
    static final java.util.regex.Pattern P_PLAIN_PKG = java.util.regex.Pattern.compile("^[a-zA-Z][a-zA-Z0-9_]*(?:\\.[a-zA-Z][a-zA-Z0-9_]*){2,}$");

    static void extractPkgRefs(String val, boolean loose, Set<String> out) {
        if (val == null || val.length() == 0) return;
        String v = val.replace("\u0000", "");
        if (v.contains("package=") || v.contains("package:") || v.contains("component=") || v.contains("intent:") || loose) {
            java.util.regex.Matcher m = P_PKG_EQ.matcher(v);
            while (m.find()) if (m.group(1).length() >= 5) out.add(m.group(1));
            java.util.regex.Matcher m2 = P_CMP.matcher(v);
            while (m2.find()) if (m2.group(1).length() >= 5 && m2.group(1).contains(".")) out.add(m2.group(1));
        }
        String t = v.trim();
        if (P_PLAIN_PKG.matcher(t).matches() && !t.endsWith(".apk")) out.add(t);
    }

    static void forceStopPkg(String pkg) {
        try {
            Class<?> smCls = Class.forName("android.os.ServiceManager");
            Object raw = smCls.getMethod("getService", String.class).invoke(null, "activity");
            Class<?> stubCls = Class.forName("android.app.IActivityManager$Stub");
            Object am = stubCls.getMethod("asInterface", Class.forName("android.os.IBinder")).invoke(null, raw);
            for (Method m : am.getClass().getMethods()) {
                if ("forceStopPackage".equals(m.getName())) {
                    Class<?>[] pt = m.getParameterTypes();
                    Object[] pa = new Object[pt.length];
                    for (int i = 0; i < pt.length; i++) {
                        if (pt[i] == String.class) pa[i] = pkg;
                        else if (pt[i] == int.class) pa[i] = Integer.valueOf(0);
                        else if (pt[i] == boolean.class) pa[i] = Boolean.FALSE;
                        else pa[i] = null;
                    }
                    m.invoke(am, pa);
                    return;
                }
            }
        } catch (Throwable ignored) {}
    }

    static void copyFile(File src, File dst) throws Exception {
        if (!src.exists() || src.length() > 64 * 1024 * 1024) return;
        FileInputStream in = new FileInputStream(src);
        FileOutputStream out = new FileOutputStream(dst);
        byte[] b = new byte[16384];
        int n;
        while ((n = in.read(b)) > 0) out.write(b, 0, n);
        out.getFD().sync();
        out.close();
        in.close();
    }

    static final class IdList {
        final List<Long> list = new ArrayList<Long>();
        void add(long v) { Long b = Long.valueOf(v); if (!list.contains(b)) list.add(b); }
        String join() {
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < list.size(); i++) { if (i > 0) sb.append(","); sb.append(list.get(i).longValue()); }
            return sb.toString();
        }
    }

    public static void main(String[] args) {
        String targetPkg = (args != null && args.length > 0) ? args[0] : "";
        if (!isValidPkg(targetPkg)) { System.out.println("ICON_ROWS=0 ICON_DBS=0"); System.exit(0); }

        String bakPath = System.getenv("MTK_BAK_DIR");
        if (bakPath == null || bakPath.length() < 6 || bakPath.contains("..")) bakPath = "/data/local/tmp/.deepbak";
        File bdir = new File(bakPath);

        List<String> lpkgs = findLaunchers(targetPkg);
        List<String> ops = new ArrayList<String>();
        Set<String> matchedDbPaths = new HashSet<String>();
        Map<String, Boolean> instCache = new HashMap<String, Boolean>();
        int targetHits = 0, orphanHits = 0;

        for (String lp : lpkgs) {
            File dbDir = new File("/data/data/" + lp + "/databases");
            File[] files = dbDir.listFiles();
            if (files == null) continue;
            for (File f : files) {
                if (!f.isFile() || f.length() <= 0 || f.length() > 64 * 1024 * 1024) continue;
                String nm = f.getName();
                if (nm.endsWith("-wal") || nm.endsWith("-shm") || nm.endsWith("-journal")) continue;
                SQLiteDatabase db = null;
                try {
                    db = SQLiteDatabase.openDatabase(f.getAbsolutePath(), null, SQLiteDatabase.OPEN_READONLY);
                    List<String> tables = new ArrayList<String>();
                    Cursor tc = null;
                    try {
                        tc = db.rawQuery("SELECT name FROM sqlite_master WHERE type='table'", null);
                        while (tc.moveToNext()) {
                            String tn = tc.getString(0);
                            if (safeName(tn) && !tn.startsWith("sqlite_") && !tn.equals("android_metadata")) tables.add(tn);
                        }
                    } finally { if (tc != null) tc.close(); }

                    for (String tn : tables) {
                        List<String> allCols = new ArrayList<String>();
                        Cursor pc = null;
                        try {
                            pc = db.rawQuery("PRAGMA table_info(\"" + tn + "\")", null);
                            while (pc.moveToNext()) {
                                String cn = pc.getString(1);
                                if (safeName(cn) && !"rowid".equalsIgnoreCase(cn)) allCols.add(cn);
                            }
                        } finally { if (pc != null) pc.close(); }
                        if (allCols.isEmpty()) continue;

                        StringBuilder sel = new StringBuilder("SELECT rowid");
                        for (String c : allCols) sel.append(",CAST(\"").append(c).append("\" AS TEXT)");
                        sel.append(" FROM \"").append(tn).append("\"");
                        Cursor mc = null;
                        try {
                            mc = db.rawQuery(sel.toString(), null);
                            IdList ids = new IdList();
                            int rowsSeen = 0;
                            while (mc.moveToNext()) {
                                if (++rowsSeen > 20000) break;
                                long rid = mc.getLong(0);
                                boolean rowT = false;
                                Set<String> pkgRefs = new HashSet<String>();
                                for (int ci = 0; ci < allCols.size(); ci++) {
                                    String cn = allCols.get(ci).toLowerCase(java.util.Locale.US);
                                    String raw = mc.isNull(ci + 1) ? "" : mc.getString(ci + 1);
                                    String clean = raw.replace("\u0000", "");
                                    if (clean.length() > 200) clean = clean.substring(0, 200);
                                    if (hasPkgToken(clean, targetPkg)) rowT = true;
                                    boolean cnPkg = cn.contains("intent") || cn.contains("pkg") || cn.contains("package") || cn.contains("component") || cn.contains("uri");
                                    extractPkgRefs(raw, cnPkg, pkgRefs);
                                }
                                boolean rowOrphan = false;
                                if (!rowT && !pkgRefs.isEmpty()) {
                                    boolean allGone = true;
                                    for (String rp : pkgRefs) {
                                        if (!isValidPkg(rp) || rp.equals("android") || pmInstalled(rp, instCache)) { allGone = false; break; }
                                    }
                                    if (allGone) rowOrphan = true;
                                }
                                if (rowT || rowOrphan) {
                                    ids.add(rid);
                                    if (rowT) targetHits++; else orphanHits++;
                                }
                            }
                            if (!ids.list.isEmpty()) {
                                ops.add(f.getAbsolutePath() + "\n" + tn + "\n" + ids.join());
                                matchedDbPaths.add(f.getAbsolutePath());
                            }
                        } catch (Throwable ignored) {
                        } finally { if (mc != null) mc.close(); }
                    }
                } catch (Throwable ignored) {
                } finally { try { if (db != null) db.close(); } catch (Throwable ignored) {} }
            }
        }

        int deletedRows = 0, modifiedDbs = 0;
        if (!ops.isEmpty()) {
            try { bdir.mkdirs(); bdir.setReadable(false, false); bdir.setReadable(true, true); bdir.setWritable(false, false); bdir.setWritable(true, true); } catch (Throwable ignored) {}
            for (String p : matchedDbPaths) {
                try {
                    File f = new File(p);
                    String bname = f.getParentFile().getParentFile().getName() + "_" + f.getName();
                    File dst = new File(bdir, bname);
                    copyFile(f, dst);
                    File fw = new File(p + "-wal"), fs = new File(p + "-shm");
                    if (fw.exists()) copyFile(fw, new File(bdir, bname + "-wal"));
                    if (fs.exists()) copyFile(fs, new File(bdir, bname + "-shm"));
                } catch (Throwable ignored) {}
            }
            for (String lp : lpkgs) forceStopPkg(lp);
            try { Thread.sleep(300); } catch (Throwable ignored) {}

            Set<String> doneDb = new HashSet<String>();
            for (String op : ops) {
                String[] seg = op.split("\n");
                if (seg.length < 3) continue;
                SQLiteDatabase db = null;
                try {
                    db = SQLiteDatabase.openDatabase(seg[0], null, SQLiteDatabase.OPEN_READWRITE);
                    String tn = seg[1], idcsv = seg[2];
                    String[] arr = idcsv.split(",");
                    StringBuilder batch = new StringBuilder();
                    int bc = 0;
                    for (String id : arr) {
                        if (id.length() == 0) continue;
                        if (batch.length() > 0) batch.append(",");
                        batch.append(id); bc++;
                        if (bc >= 200) { db.execSQL("DELETE FROM \"" + tn + "\" WHERE rowid IN (" + batch.toString() + ")"); deletedRows += bc; batch.setLength(0); bc = 0; }
                    }
                    if (bc > 0) { db.execSQL("DELETE FROM \"" + tn + "\" WHERE rowid IN (" + batch.toString() + ")"); deletedRows += bc; }
                    if (!doneDb.contains(seg[0])) { doneDb.add(seg[0]); modifiedDbs++; }
                } catch (Throwable ignored) {
                } finally { try { if (db != null) db.close(); } catch (Throwable ignored) {} }
            }
        }
        System.out.println("ICON_ROWS=" + deletedRows + " TARGET=" + targetHits + " ORPHAN=" + orphanHits + " DBS=" + modifiedDbs + " LPKGS=" + lpkgs.size());
        System.out.flush();
        System.exit(0);
    }
}
