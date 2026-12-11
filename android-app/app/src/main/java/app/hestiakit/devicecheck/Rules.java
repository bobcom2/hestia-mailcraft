package app.hestiakit.devicecheck;

import android.annotation.SuppressLint;
import android.app.ActivityManager;
import android.app.ActivityOptions;
import android.app.admin.DevicePolicyManager;
import android.app.admin.SystemUpdateInfo;
import android.app.admin.SystemUpdatePolicy;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.SharedPreferences;
import android.location.Location;
import android.location.LocationManager;
import android.net.ConnectivityManager;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.wifi.WifiInfo;
import android.net.wifi.WifiManager;
import android.os.BatteryManager;
import android.os.Build;
import android.os.Environment;
import android.os.StatFs;
import android.os.SystemClock;
import android.os.UserManager;
import android.telephony.TelephonyManager;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayInputStream;
import java.security.MessageDigest;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

/** The device policy's switches as Android settings, the phone's health and network, and finding
 *  the phone. Only used where the app is the device owner. */
final class Rules {
    private static final String PREFS = "rules";

    /** Each "no_..." switch of the policy, the rule it is reported under, and Android's restriction. */
    private static final String[][] SWITCHES = {
            {"no_install_apps", "install_apps", UserManager.DISALLOW_INSTALL_APPS},
            {"no_uninstall_apps", "uninstall_apps", UserManager.DISALLOW_UNINSTALL_APPS},
            {"no_mic", "mic", UserManager.DISALLOW_UNMUTE_MICROPHONE},
            {"no_bluetooth", "bluetooth", UserManager.DISALLOW_BLUETOOTH},
            {"no_usb_files", "usb_files", UserManager.DISALLOW_USB_FILE_TRANSFER},
            {"no_sd_card", "sd_card", UserManager.DISALLOW_MOUNT_PHYSICAL_MEDIA},
            {"no_wifi_change", "wifi_change", UserManager.DISALLOW_CONFIG_WIFI},
            {"no_tethering", "tethering", UserManager.DISALLOW_CONFIG_TETHERING},
            {"no_vpn_change", "vpn_change", UserManager.DISALLOW_CONFIG_VPN},
            {"no_account_change", "account_change", UserManager.DISALLOW_MODIFY_ACCOUNTS},
            {"no_date_change", "date_change", UserManager.DISALLOW_CONFIG_DATE_TIME},
            {"no_safe_boot", "safe_boot", UserManager.DISALLOW_SAFE_BOOT},
            {"no_airplane", "airplane", "no_airplane_mode"},
    };

    private Rules() {
    }

    private static DevicePolicyManager dpm(Context c) {
        return (DevicePolicyManager) c.getSystemService(Context.DEVICE_POLICY_SERVICE);
    }

    private static String[] list(String s) {
        s = s == null ? "" : s.trim();
        return s.isEmpty() ? new String[0] : s.split("\\s+");
    }

    /** The rules beyond the first few, kept on this phone; what came of each goes into OUT. */
    static void apply(Context c, JSONObject p, JSONObject out) {
        DevicePolicyManager d = dpm(c);
        ComponentName a = Owner.admin(c);
        c.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putString("policy", p.toString()).apply();
        for (String[] s : SWITCHES) {
            rule(out, s[1], () -> restrict(d, a, s[2], "yes".equals(p.optString(s[0]))));
        }
        rule(out, "camera", () -> d.setCameraDisabled(a, "yes".equals(p.optString("no_camera"))));
        rule(out, "wipe_after_fails", () -> d.setMaximumFailedPasswordsForWipe(a, p.optInt("wipe_after_fails", 0)));
        rule(out, "lock_screen", () -> {
            int f = 0;
            if ("yes".equals(p.optString("no_lock_camera"))) {
                f |= DevicePolicyManager.KEYGUARD_DISABLE_SECURE_CAMERA;
            }
            if ("yes".equals(p.optString("no_lock_notifications"))) {
                f |= DevicePolicyManager.KEYGUARD_DISABLE_SECURE_NOTIFICATIONS;
            }
            d.setKeyguardDisabledFeatures(a, f);
        });
        rule(out, "screenshots", () -> capture(c, RemoteService.sessionOpen()));
        rule(out, "update_mode", () -> {
            if (Build.VERSION.SDK_INT < 23) {
                return;
            }
            String m = p.optString("update_mode");
            d.setSystemUpdatePolicy(a, "auto".equals(m) ? SystemUpdatePolicy.createAutomaticInstallPolicy()
                    : "night".equals(m) ? SystemUpdatePolicy.createWindowedInstallPolicy(120, 300)
                    : "postpone".equals(m) ? SystemUpdatePolicy.createPostponeInstallPolicy() : null);
        });
        rule(out, "blocked_apps", () -> {
            SharedPreferences sp = c.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
            Set<String> now = new HashSet<>(Arrays.asList(list(p.optString("blocked_apps"))));
            now.remove(c.getPackageName());
            for (String pkg : sp.getStringSet("hidden", new HashSet<>())) {
                if (!now.contains(pkg)) {
                    d.setApplicationHidden(a, pkg, false);
                }
            }
            for (String pkg : now) {
                d.setApplicationHidden(a, pkg, true);
            }
            sp.edit().putStringSet("hidden", now).apply();
        });
        rule(out, "kiosk", () -> kiosk(c, d, a, list(p.optString("kiosk_apps"))));
        rule(out, "security_log", () -> {
            if (Build.VERSION.SDK_INT >= 24) {
                d.setSecurityLoggingEnabled(a, "yes".equals(p.optString("security_log")));
            }
        });
        rule(out, "network_log", () -> {
            if (Build.VERSION.SDK_INT >= 26) {
                d.setNetworkLoggingEnabled(a, "yes".equals(p.optString("network_log")));
            }
        });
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

    /** Screenshots and screen recording, as the policy says; always allowed while a remote
     *  session is open, since remote control is a screen recording itself. */
    static void capture(Context c, boolean sessionOpen) {
        if (!Owner.is(c)) {
            return;
        }
        boolean off = false;
        try {
            JSONObject p = new JSONObject(c.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString("policy", "{}"));
            off = "yes".equals(p.optString("no_screenshots")) && !sessionOpen;
        } catch (Exception ignored) {
            // no policy yet
        }
        dpm(c).setScreenCaptureDisabled(Owner.admin(c), off);
    }

    /** Kiosk mode: the phone kept to the listed apps (the first is opened); none listed, it is free. */
    private static void kiosk(Context c, DevicePolicyManager d, ComponentName a, String[] apps) {
        List<String> allowed = new ArrayList<>(Arrays.asList(apps));
        if (!allowed.isEmpty()) {
            allowed.add(c.getPackageName());
        }
        d.setLockTaskPackages(a, allowed.toArray(new String[0]));
        if (apps.length == 0 || Build.VERSION.SDK_INT < 28) {
            return;
        }
        d.setLockTaskFeatures(a, DevicePolicyManager.LOCK_TASK_FEATURE_GLOBAL_ACTIONS
                | DevicePolicyManager.LOCK_TASK_FEATURE_SYSTEM_INFO | DevicePolicyManager.LOCK_TASK_FEATURE_KEYGUARD);
        ActivityManager am = (ActivityManager) c.getSystemService(Context.ACTIVITY_SERVICE);
        if (am != null && am.getLockTaskModeState() != ActivityManager.LOCK_TASK_MODE_NONE) {
            return;
        }
        Intent open = c.getPackageManager().getLaunchIntentForPackage(apps[0]);
        if (open == null) {
            throw new IllegalStateException(apps[0] + " is not installed");
        }
        open.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        ActivityOptions o = ActivityOptions.makeBasic();
        o.setLockTaskEnabled(true);
        c.startActivity(open, o.toBundle());
    }

    /** Everything the policy switched on, lifted (the app lets go of the phone). */
    static void liftAll(Context c) {
        DevicePolicyManager d = dpm(c);
        ComponentName a = Owner.admin(c);
        for (String[] s : SWITCHES) {
            try {
                d.clearUserRestriction(a, s[2]);
            } catch (Exception ignored) {
                // was not set
            }
        }
        Step[] steps = {
                () -> d.setCameraDisabled(a, false), () -> d.setMaximumFailedPasswordsForWipe(a, 0),
                () -> d.setKeyguardDisabledFeatures(a, 0), () -> d.setScreenCaptureDisabled(a, false),
                () -> d.setSystemUpdatePolicy(a, null), () -> d.setLockTaskPackages(a, new String[0]),
                () -> d.setSecurityLoggingEnabled(a, false), () -> {
                    if (Build.VERSION.SDK_INT >= 26) {
                        d.setNetworkLoggingEnabled(a, false);
                    }
                }, () -> {
                    for (String pkg : c.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getStringSet("hidden", new HashSet<>())) {
                        d.setApplicationHidden(a, pkg, false);
                    }
                }};
        for (Step s : steps) {
            try {
                s.run();
            } catch (Exception ignored) {
                // was not set
            }
        }
    }

    /** Before the app updates itself: a policy that blocks installing apps would block that too.
     *  The next check-in puts the rules back. */
    static void allowInstall(Context c) {
        DevicePolicyManager d = dpm(c);
        ComponentName a = Owner.admin(c);
        for (String r : new String[]{UserManager.DISALLOW_INSTALL_APPS, UserManager.DISALLOW_INSTALL_UNKNOWN_SOURCES,
                "no_install_unknown_sources_globally"}) {
            try {
                d.clearUserRestriction(a, r);
            } catch (Exception ignored) {
                // was not set
            }
        }
    }

    // ------------------------------------------------------------------ health and network

    @SuppressLint({"HardwareIds", "MissingPermission"})
    @SuppressWarnings("deprecation")
    static void health(Context c, JSONObject o) {
        if (!Owner.is(c)) {
            return;
        }
        JSONObject h = new JSONObject();
        DevicePolicyManager d = dpm(c);
        ComponentName a = Owner.admin(c);
        Step[] steps = {
                () -> {
                    BatteryManager bm = (BatteryManager) c.getSystemService(Context.BATTERY_SERVICE);
                    h.put("battery", bm.getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY));
                    if (Build.VERSION.SDK_INT >= 23) {
                        h.put("charging", bm.isCharging());
                    }
                    Intent b = c.registerReceiver(null, new IntentFilter(Intent.ACTION_BATTERY_CHANGED));
                    int state = b == null ? 0 : b.getIntExtra(BatteryManager.EXTRA_HEALTH, 0);
                    h.put("battery_health", state == BatteryManager.BATTERY_HEALTH_GOOD ? "good"
                            : state == BatteryManager.BATTERY_HEALTH_OVERHEAT ? "overheating"
                            : state == BatteryManager.BATTERY_HEALTH_DEAD ? "worn out"
                            : state == BatteryManager.BATTERY_HEALTH_COLD ? "cold" : state == 0 ? "" : "failing");
                },
                () -> h.put("storage_free_gb", (int) (new StatFs(Environment.getDataDirectory().getPath()).getAvailableBytes() / 1000000000L)),
                () -> h.put("boot", System.currentTimeMillis() - SystemClock.elapsedRealtime()),
                () -> h.put("failed_unlocks", d.getCurrentFailedPasswordAttempts()),
                () -> {
                    WifiManager wm = (WifiManager) c.getApplicationContext().getSystemService(Context.WIFI_SERVICE);
                    WifiInfo wi = wm == null ? null : wm.getConnectionInfo();
                    String ssid = wi == null ? "" : String.valueOf(wi.getSSID()).replace("\"", "");
                    h.put("wifi", "<unknown ssid>".equals(ssid) ? "" : ssid);
                },
                () -> {
                    ConnectivityManager cm = (ConnectivityManager) c.getSystemService(Context.CONNECTIVITY_SERVICE);
                    Network n = cm.getActiveNetwork();
                    LinkProperties lp = n == null ? null : cm.getLinkProperties(n);
                    JSONArray ips = new JSONArray();
                    for (LinkAddress la : lp == null ? new ArrayList<LinkAddress>() : lp.getLinkAddresses()) {
                        if (!la.getAddress().isLinkLocalAddress()) {
                            ips.put(la.getAddress().getHostAddress());
                        }
                    }
                    h.put("ip", ips);
                },
                () -> h.put("mac", d.getWifiMacAddress(a)),
                () -> {
                    TelephonyManager tm = (TelephonyManager) c.getSystemService(Context.TELEPHONY_SERVICE);
                    h.put("carrier", tm.getNetworkOperatorName());
                    h.put("sim", tm.getSimOperatorName());
                    String number = tm.getLine1Number();
                    h.put("phone", number == null ? "" : number);
                },
                () -> {
                    if (Build.VERSION.SDK_INT >= 26) {
                        SystemUpdateInfo u = d.getPendingSystemUpdate(a);
                        h.put("pending_update", u == null ? 0 : u.getReceivedTime());
                    }
                },
                () -> {
                    if (Build.VERSION.SDK_INT >= 28) {
                        LocationManager lm = (LocationManager) c.getSystemService(Context.LOCATION_SERVICE);
                        h.put("location_on", lm.isLocationEnabled());
                    }
                },
                () -> {
                    JSONArray certs = new JSONArray();
                    CertificateFactory cf = CertificateFactory.getInstance("X.509");
                    for (byte[] der : d.getInstalledCaCerts(a)) {
                        X509Certificate x = (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(der));
                        StringBuilder sb = new StringBuilder();
                        for (byte b : MessageDigest.getInstance("SHA-256").digest(der)) {
                            sb.append(String.format("%02x", b));
                        }
                        certs.put(new JSONObject().put("name", x.getSubjectX500Principal().getName()).put("sha", sb.toString()));
                    }
                    h.put("certs", certs);
                }};
        for (Step s : steps) {
            try {
                s.run();
            } catch (Exception ignored) {
                // that part goes without
            }
        }
        try {
            o.put("health", h);
        } catch (Exception ignored) {
            // nothing to add
        }
    }

    // ------------------------------------------------------------------ finding the phone

    /** Where the phone is now: "lat,lon,accuracy in metres,time in ms". Location is turned on first
     *  if it was off (a device owner may), and the freshest fix within 40 seconds is taken. */
    @SuppressLint("MissingPermission")
    static String locate(Context c) throws Exception {
        DevicePolicyManager d = dpm(c);
        LocationManager lm = (LocationManager) c.getSystemService(Context.LOCATION_SERVICE);
        if (Build.VERSION.SDK_INT >= 30 && !lm.isLocationEnabled()) {
            d.setLocationEnabled(Owner.admin(c), true);
        }
        final Location[] got = {null};
        if (Build.VERSION.SDK_INT >= 30) {
            String provider = Build.VERSION.SDK_INT >= 31 && lm.getAllProviders().contains(LocationManager.FUSED_PROVIDER)
                    ? LocationManager.FUSED_PROVIDER
                    : lm.isProviderEnabled(LocationManager.GPS_PROVIDER) ? LocationManager.GPS_PROVIDER : LocationManager.NETWORK_PROVIDER;
            CountDownLatch done = new CountDownLatch(1);
            lm.getCurrentLocation(provider, null, Executors.newSingleThreadExecutor(), l -> {
                got[0] = l;
                done.countDown();
            });
            done.await(40, TimeUnit.SECONDS);
        }
        if (got[0] == null) {
            for (String p : lm.getProviders(true)) {
                Location l = lm.getLastKnownLocation(p);
                if (l != null && (got[0] == null || l.getTime() > got[0].getTime())) {
                    got[0] = l;
                }
            }
        }
        if (got[0] == null) {
            throw new Exception("no location could be had (location off, or no signal)");
        }
        Location l = got[0];
        return String.format(Locale.ROOT, "%.6f,%.6f,%d,%d", l.getLatitude(), l.getLongitude(), Math.round(l.getAccuracy()), l.getTime());
    }
}
