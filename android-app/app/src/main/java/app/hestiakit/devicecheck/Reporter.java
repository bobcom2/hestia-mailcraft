package app.hestiakit.devicecheck;

import android.app.ActivityManager;
import android.app.KeyguardManager;
import android.app.admin.DevicePolicyManager;
import android.content.Context;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.Environment;
import android.os.StatFs;
import android.provider.Settings;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.cert.Certificate;

/** What the app reads on this phone. Nothing else: no location, contacts, messages or files. The
 *  list of apps only where the app is the device owner (the organization's own phones); otherwise
 *  only whether one of a few rooting apps is installed. */
final class Reporter {
    private static final String[] SU_PATHS = {"/system/bin/su", "/system/xbin/su", "/sbin/su", "/su/bin/su",
            "/data/local/xbin/su", "/data/local/bin/su", "/system/sd/xbin/su", "/system/bin/failsafe/su",
            "/data/local/su", "/system/app/Superuser.apk"};
    private static final String[] ROOT_APPS = {"com.topjohnwu.magisk", "io.github.huskydg.magisk", "io.github.vvb2060.magisk",
            "me.weishu.kernelsu", "com.rifsxd.ksunext", "me.bmax.apatch", "eu.chainfire.supersu",
            "com.koushikdutta.superuser", "com.noshufou.android.su"};

    private static final String ATTEST_KEY = "hestia-attest";

    private Reporter() {
    }

    /** The security chip's statement about this phone, signed over CHALLENGE: a throwaway key is
     *  made in the chip, and the chain of certificates the chip gives for it is sent as it is. */
    static JSONArray attest(String challenge) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore");
        g.initialize(new KeyGenParameterSpec.Builder(ATTEST_KEY, KeyProperties.PURPOSE_SIGN)
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setAttestationChallenge(challenge.getBytes(StandardCharsets.UTF_8))
                .build());
        g.generateKeyPair();
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        JSONArray out = new JSONArray();
        try {
            Certificate[] chain = ks.getCertificateChain(ATTEST_KEY);
            for (int i = 0; chain != null && i < chain.length; i++) {
                out.put(Base64.encodeToString(chain[i].getEncoded(), Base64.NO_WRAP));
            }
        } finally {
            ks.deleteEntry(ATTEST_KEY);
        }
        return out;
    }

    /** INFO with the chip's statement added, or why there is none. */
    static void addAttestation(JSONObject info, String challenge) throws JSONException {
        if (challenge == null || challenge.isEmpty()) {
            return;
        }
        try {
            info.put("attest", attest(challenge));
        } catch (Exception e) {
            info.put("attest", new JSONArray());
            info.put("attest_error", String.valueOf(e.getMessage()));
        }
    }

    static JSONObject read(Context c) throws JSONException {
        JSONObject o = new JSONObject();
        o.put("platform", "android");
        o.put("maker", Build.MANUFACTURER);
        o.put("model_code", Build.MODEL);
        o.put("os_version", Build.VERSION.RELEASE);
        o.put("sdk", Build.VERSION.SDK_INT);
        o.put("patch", Build.VERSION.SECURITY_PATCH);
        o.put("build_tags", Build.TAGS == null ? "" : Build.TAGS);
        if (Build.SUPPORTED_ABIS.length > 0) {
            o.put("abi", Build.SUPPORTED_ABIS[0]);
        }
        if (Build.VERSION.SDK_INT >= 25) {
            String name = Settings.Global.getString(c.getContentResolver(), Settings.Global.DEVICE_NAME);
            if (name != null) {
                o.put("name", name);
            }
        }

        KeyguardManager kg = (KeyguardManager) c.getSystemService(Context.KEYGUARD_SERVICE);
        if (kg != null) {
            o.put("screen_lock", kg.isDeviceSecure());
        }
        DevicePolicyManager dpm = (DevicePolicyManager) c.getSystemService(Context.DEVICE_POLICY_SERVICE);
        if (dpm != null) {
            switch (dpm.getStorageEncryptionStatus()) {
                case DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE:
                    o.put("encryption", "active");
                    break;
                case DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE_PER_USER:
                    o.put("encryption", "per_user");
                    break;
                case DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE_DEFAULT_KEY:
                    o.put("encryption", "default_key");
                    break;
                case DevicePolicyManager.ENCRYPTION_STATUS_INACTIVE:
                    o.put("encryption", "inactive");
                    break;
                case DevicePolicyManager.ENCRYPTION_STATUS_UNSUPPORTED:
                    o.put("encryption", "unsupported");
                    break;
                default:
                    break;
            }
        }
        o.put("usb_debug", Settings.Global.getInt(c.getContentResolver(), Settings.Global.ADB_ENABLED, 0) == 1);
        o.put("dev_options", Settings.Global.getInt(c.getContentResolver(), Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0) == 1);

        JSONArray su = new JSONArray();
        for (String p : SU_PATHS) {
            if (new File(p).exists()) {
                su.put(p);
            }
        }
        o.put("su_paths", su);
        JSONArray apps = new JSONArray();
        PackageManager pm = c.getPackageManager();
        for (String a : ROOT_APPS) {
            try {
                pm.getPackageInfo(a, 0);
                apps.put(a);
            } catch (PackageManager.NameNotFoundException ignored) {
                // not installed
            }
        }
        o.put("root_apps", apps);
        o.put("remote_ready", RemoteService.enabled(c));
        Owner.identifiers(c, o);
        Owner.apps(c, o);
        Rules.health(c, o);

        ActivityManager am = (ActivityManager) c.getSystemService(Context.ACTIVITY_SERVICE);
        if (am != null) {
            ActivityManager.MemoryInfo mi = new ActivityManager.MemoryInfo();
            am.getMemoryInfo(mi);
            o.put("memory_mb", (int) (mi.totalMem / (1024 * 1024)));
        }
        try {
            StatFs fs = new StatFs(Environment.getDataDirectory().getPath());
            o.put("storage_gb", (int) Math.round(fs.getTotalBytes() / 1e9));
        } catch (IllegalArgumentException ignored) {
            // the size can't be read
        }
        try {
            o.put("app_version", c.getPackageManager().getPackageInfo(c.getPackageName(), 0).versionName);
        } catch (PackageManager.NameNotFoundException ignored) {
            // can't happen for our own package
        }
        return o;
    }
}
