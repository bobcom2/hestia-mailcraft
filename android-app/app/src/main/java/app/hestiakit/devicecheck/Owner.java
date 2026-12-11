package app.hestiakit.devicecheck;

import android.Manifest;
import android.annotation.SuppressLint;
import android.app.PendingIntent;
import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageInstaller;
import android.os.Build;
import android.os.UserManager;
import android.telephony.TelephonyManager;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URL;
import java.security.MessageDigest;

/** What the app can do when it is the phone's device owner: read its IMEI and serial number,
 *  keep it to the policy, and lock, restart or erase it when the server says so. */
final class Owner {
    private static final String PREFS = "owner";

    private Owner() {
    }

    static ComponentName admin(Context c) {
        return new ComponentName(c, AdminReceiver.class);
    }

    private static DevicePolicyManager dpm(Context c) {
        return (DevicePolicyManager) c.getSystemService(Context.DEVICE_POLICY_SERVICE);
    }

    static boolean is(Context c) {
        DevicePolicyManager d = dpm(c);
        return d != null && d.isDeviceOwnerApp(c.getPackageName());
    }

    /** Permissions a device owner may give itself: the phone's identifiers and notifications. */
    static void grantSelf(Context c) {
        if (!is(c) || Build.VERSION.SDK_INT < 23) {
            return;
        }
        DevicePolicyManager d = dpm(c);
        java.util.List<String> wanted = new java.util.ArrayList<>(java.util.Arrays.asList(Manifest.permission.READ_PHONE_STATE,
                Manifest.permission.ACCESS_FINE_LOCATION, Manifest.permission.ACCESS_COARSE_LOCATION));
        if (Build.VERSION.SDK_INT >= 26) {
            wanted.add(Manifest.permission.READ_PHONE_NUMBERS);
        }
        if (Build.VERSION.SDK_INT >= 29 && Tracker.every(c) > 0) {
            // live location, only while it is on
            wanted.add(Manifest.permission.ACCESS_BACKGROUND_LOCATION);
        }
        if (Build.VERSION.SDK_INT >= 33) {
            wanted.add(Manifest.permission.POST_NOTIFICATIONS);
        }
        for (String p : wanted) {
            try {
                d.setPermissionGrantState(admin(c), c.getPackageName(), p, DevicePolicyManager.PERMISSION_GRANT_STATE_GRANTED);
            } catch (Exception ignored) {
                // not given: the report goes without it
            }
        }
    }

    /** IMEI and serial number, which only a device owner may read. */
    @SuppressLint({"HardwareIds", "MissingPermission"})
    static void identifiers(Context c, JSONObject o) {
        try {
            o.put("owner", is(c));
            if (!is(c) || Build.VERSION.SDK_INT < 26) {
                return;
            }
            grantSelf(c);
            JSONArray imeis = new JSONArray();
            TelephonyManager tm = (TelephonyManager) c.getSystemService(Context.TELEPHONY_SERVICE);
            if (tm != null) {
                int slots = Build.VERSION.SDK_INT >= 30 ? tm.getActiveModemCount() : tm.getPhoneCount();
                for (int i = 0; i < Math.max(1, slots); i++) {
                    try {
                        String imei = tm.getImei(i);
                        if (imei != null && !imei.isEmpty()) {
                            imeis.put(imei);
                        }
                    } catch (Exception ignored) {
                        // a slot without a modem
                    }
                }
            }
            o.put("imei", imeis);
            try {
                o.put("serial", Build.getSerial());
            } catch (Exception ignored) {
                // not allowed on this phone
            }
        } catch (Exception ignored) {
            // the report goes without them
        }
    }

    /** The apps on a phone the app manages: name, package, version, where each came from. Only
     *  sent as device owner, which only the organization's own phones have. */
    @SuppressWarnings("deprecation")
    static void apps(Context c, JSONObject o) {
        if (!is(c)) {
            return;
        }
        try {
            android.content.pm.PackageManager pm = c.getPackageManager();
            JSONArray out = new JSONArray();
            for (android.content.pm.PackageInfo pi : pm.getInstalledPackages(0)) {
                android.content.pm.ApplicationInfo ai = pi.applicationInfo;
                if (ai == null) {
                    continue;
                }
                JSONObject a = new JSONObject();
                a.put("p", pi.packageName);
                a.put("n", String.valueOf(ai.loadLabel(pm)));
                a.put("v", pi.versionName == null ? "" : pi.versionName);
                a.put("sys", (ai.flags & android.content.pm.ApplicationInfo.FLAG_SYSTEM) != 0);
                a.put("i", pi.firstInstallTime);
                a.put("u", pi.lastUpdateTime);
                String from = null;
                try {
                    from = Build.VERSION.SDK_INT >= 30 ? pm.getInstallSourceInfo(pi.packageName).getInstallingPackageName()
                            : pm.getInstallerPackageName(pi.packageName);
                } catch (Exception ignored) {
                    // not known
                }
                a.put("s", from == null ? "" : from);
                out.put(a);
            }
            o.put("apps", out);
        } catch (Exception ignored) {
            // the report goes without it
        }
    }

    /** The policy from the server, kept on this phone. Answers what came of each rule. */
    static JSONObject apply(Context c, JSONObject p) {
        JSONObject out = new JSONObject();
        if (p == null || !is(c)) {
            return out;
        }
        DevicePolicyManager d = dpm(c);
        ComponentName a = admin(c);
        rule(out, "keep_app", () -> d.setUninstallBlocked(a, c.getPackageName(), true));
        rule(out, "screen_lock", () -> {
            boolean on = "yes".equals(p.optString("screen_lock"));
            if (Build.VERSION.SDK_INT >= 31) {
                d.setRequiredPasswordComplexity(on ? DevicePolicyManager.PASSWORD_COMPLEXITY_LOW
                        : DevicePolicyManager.PASSWORD_COMPLEXITY_NONE);
            } else {
                d.setPasswordQuality(a, on ? DevicePolicyManager.PASSWORD_QUALITY_SOMETHING
                        : DevicePolicyManager.PASSWORD_QUALITY_UNSPECIFIED);
            }
        });
        rule(out, "idle_lock", () -> d.setMaximumTimeToLock(a, p.optInt("idle_lock_minutes", 0) * 60000L));
        rule(out, "usb_debug", () -> restrict(d, a, UserManager.DISALLOW_DEBUGGING_FEATURES, "yes".equals(p.optString("no_usb_debug"))));
        rule(out, "unknown_sources", () -> restrict(d, a, Build.VERSION.SDK_INT >= 29
                ? UserManager.DISALLOW_INSTALL_UNKNOWN_SOURCES_GLOBALLY : UserManager.DISALLOW_INSTALL_UNKNOWN_SOURCES,
                "yes".equals(p.optString("no_unknown_sources"))));
        // cloned apps (a second WhatsApp and the like) may be made again on an owned phone
        rule(out, "clones", () -> d.clearUserRestriction(a, "no_add_clone_profile"));
        rule(out, "factory_reset",() -> restrict(d, a, UserManager.DISALLOW_FACTORY_RESET, "yes".equals(p.optString("no_factory_reset"))));
        Rules.apply(c, p, out);
        return out;
    }

    private interface Step {
        void run() throws Exception;
    }

    private static void rule(JSONObject out, String key, Step s) {
        try {
            s.run();
            out.put(key, "ok");
        } catch (Exception e) {
            try {
                out.put(key, String.valueOf(e.getMessage()));
            } catch (Exception ignored) {
                // nothing to say
            }
        }
    }

    private static void restrict(DevicePolicyManager d, ComponentName a, String what, boolean on) {
        if (on) {
            d.addUserRestriction(a, what);
        } else {
            d.clearUserRestriction(a, what);
        }
    }

    /** One order from the server. Restart and erase are answered before they are carried out. */
    static String run(Context c, String what, String arg, long order, Runnable answered) throws Exception {
        if (!is(c)) {
            throw new Exception("the app is not this phone's device owner");
        }
        DevicePolicyManager d = dpm(c);
        switch (what) {
            case "lock":
                d.lockNow();
                return "locked";
            case "restart":
                answered.run();
                d.reboot(admin(c));
                return "restarting";
            case "wipe":
                answered.run();
                if (Build.VERSION.SDK_INT >= 34) {
                    d.wipeDevice(0);
                } else {
                    d.wipeData(0);
                }
                return "erasing";
            case "update":
                return update(c, Store.server(c), "");
            case "locate":
                grantSelf(c);
                return Rules.locate(c);
            case "install":
                return install(c, arg, order);
            case "remove":
                return remove(c, arg, order);
            case "track":
                // how often came with the check-in, and is already in force
                return "live location " + Tracker.words(Tracker.every(c));
            default:
                throw new Exception("unknown order " + what);
        }
    }

    /** No longer the device owner: what it held the phone to is lifted first. */
    static void release(Context c) {
        if (!is(c)) {
            return;
        }
        DevicePolicyManager d = dpm(c);
        ComponentName a = admin(c);
        Rules.liftAll(c);
        for (String r : new String[]{UserManager.DISALLOW_DEBUGGING_FEATURES, UserManager.DISALLOW_INSTALL_UNKNOWN_SOURCES,
                UserManager.DISALLOW_FACTORY_RESET}) {
            try {
                d.clearUserRestriction(a, r);
            } catch (Exception ignored) {
                // was not set
            }
        }
        if (Build.VERSION.SDK_INT >= 29) {
            try {
                d.clearUserRestriction(a, UserManager.DISALLOW_INSTALL_UNKNOWN_SOURCES_GLOBALLY);
            } catch (Exception ignored) {
                // was not set
            }
        }
        try {
            d.setUninstallBlocked(a, c.getPackageName(), false);
            d.setMaximumTimeToLock(a, 0);
            d.clearDeviceOwnerApp(c.getPackageName());
        } catch (Exception ignored) {
            // stays owner; it can still be taken off in Settings by a reset
        }
    }

    /** The app's own file, as a hex SHA-256. */
    private static String sha(File f) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        try (InputStream in = new FileInputStream(f)) {
            byte[] b = new byte[65536];
            for (int n; (n = in.read(b)) > 0; ) {
                md.update(b, 0, n);
            }
        }
        StringBuilder s = new StringBuilder();
        for (byte x : md.digest()) {
            s.append(String.format("%02x", x));
        }
        return s.toString();
    }

    /** When the server has a different app than this one, it is fetched and put in place; a
     *  device owner needs nobody to press Install. Each version is tried once. */
    static String update(Context c, String server, String wanted) throws Exception {
        return update(c, server, wanted, false);
    }

    /** This app's own file as a hex SHA-256, worked out once per installed version. */
    static String mySha(Context c) {
        try {
            long at = c.getPackageManager().getPackageInfo(c.getPackageName(), 0).lastUpdateTime;
            SharedPreferences p = c.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
            if (p.getLong("sha_at", 0) != at) {
                p.edit().putString("sha", sha(new File(c.getPackageCodePath()))).putLong("sha_at", at).apply();
            }
            return p.getString("sha", "");
        } catch (Exception e) {
            return "";
        }
    }

    /** An app the server keeps (named by its SHA-256): fetched, checked, and installed without asking. */
    static String install(Context c, String sha, long order) throws Exception {
        if (!sha.matches("[0-9a-f]{64}")) {
            throw new Exception("which app");
        }
        File f = new File(c.getCacheDir(), "install-" + order + ".apk");
        try {
            JSONObject body = new JSONObject().put("action", "apk").put("id", Store.id(c)).put("secret", Store.secret(c)).put("sha", sha);
            Api.download(Store.server(c), body, f);
            if (!sha.equalsIgnoreCase(sha(f))) {
                throw new Exception("the app fetched is not the one the server named");
            }
            Rules.allowInstall(c);
            PackageInstaller pi = c.getPackageManager().getPackageInstaller();
            PackageInstaller.SessionParams sp = new PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL);
            if (Build.VERSION.SDK_INT >= 31) {
                sp.setRequireUserAction(PackageInstaller.SessionParams.USER_ACTION_NOT_REQUIRED);
            }
            int id = pi.createSession(sp);
            try (PackageInstaller.Session s = pi.openSession(id)) {
                try (InputStream in = new FileInputStream(f); OutputStream out = s.openWrite("app", 0, f.length())) {
                    byte[] b = new byte[65536];
                    for (int n; (n = in.read(b)) > 0; ) {
                        out.write(b, 0, n);
                    }
                    s.fsync(out);
                }
                s.commit(answer(c, order, "install").getIntentSender());
            }
        } finally {
            f.delete();
        }
        return "fetched and handed to Android to install";
    }

    /** An app taken off the phone, without asking. */
    static String remove(Context c, String pkg, long order) throws Exception {
        if (!pkg.matches("[A-Za-z][\\w]*(\\.[A-Za-z][\\w]*)+") || pkg.equals(c.getPackageName())) {
            throw new Exception("which app");
        }
        c.getPackageManager().getPackageInstaller().uninstall(pkg, answer(c, order, "remove").getIntentSender());
        return "handed to Android to remove";
    }

    /** Where Android says what came of an install or a removal. */
    private static PendingIntent answer(Context c, long order, String what) {
        Intent done = new Intent(c, InstallReceiver.class).putExtra("order", order).putExtra("what", what);
        int flags = PendingIntent.FLAG_UPDATE_CURRENT | (Build.VERSION.SDK_INT >= 31 ? PendingIntent.FLAG_MUTABLE : 0);
        return PendingIntent.getBroadcast(c, (int) (order & 0x7fffffff), done, flags);
    }

    /** BY_HAND: "Update now" was pressed; on a phone the app doesn't own, Android then asks its user. */
    static String update(Context c, String server, String wanted, boolean byHand) throws Exception {
        if ((!is(c) && !byHand) || server.isEmpty()) {
            return "";
        }
        if (!wanted.isEmpty() && wanted.equalsIgnoreCase(mySha(c))) {
            return "already the newest";
        }
        SharedPreferences p = c.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        if (!byHand && !wanted.isEmpty() && wanted.equals(p.getString("tried", ""))) {
            return "";
        }
        p.edit().putString("tried", wanted).apply();
        File f = new File(c.getCacheDir(), "update.apk");
        try (InputStream in = new URL(server.replaceAll("/+$", "") + "/mdm/app.php").openStream();
             OutputStream out = new java.io.FileOutputStream(f)) {
            byte[] b = new byte[65536];
            for (int n; (n = in.read(b)) > 0; ) {
                out.write(b, 0, n);
            }
        }
        if (!wanted.isEmpty() && !wanted.equalsIgnoreCase(sha(f))) {
            f.delete();
            throw new Exception("the app fetched is not the one the server named");
        }
        if (is(c)) {
            Rules.allowInstall(c);
        }
        PackageInstaller pi = c.getPackageManager().getPackageInstaller();
        PackageInstaller.SessionParams sp = new PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL);
        sp.setAppPackageName(c.getPackageName());
        int id = pi.createSession(sp);
        try (PackageInstaller.Session s = pi.openSession(id)) {
            try (InputStream in = new FileInputStream(f); OutputStream out = s.openWrite("app", 0, f.length())) {
                byte[] b = new byte[65536];
                for (int n; (n = in.read(b)) > 0; ) {
                    out.write(b, 0, n);
                }
                s.fsync(out);
            }
            Intent done = new Intent(c, UpdateReceiver.class);
            int flags = PendingIntent.FLAG_UPDATE_CURRENT | (Build.VERSION.SDK_INT >= 31 ? PendingIntent.FLAG_MUTABLE : 0);
            s.commit(PendingIntent.getBroadcast(c, 1, done, flags).getIntentSender());
        } finally {
            f.delete();
        }
        return "updating";
    }
}
