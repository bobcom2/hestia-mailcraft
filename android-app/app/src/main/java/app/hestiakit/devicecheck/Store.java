package app.hestiakit.devicecheck;

import android.content.Context;
import android.content.SharedPreferences;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;

import java.nio.charset.StandardCharsets;
import java.security.KeyStore;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/** What the app keeps: the server, the phone's id there, and its secret, which is encrypted with
 *  a key that never leaves this phone's key store. */
final class Store {
    private static final String KEY = "hestia-device-check";
    private static final String PREFS = "check";

    private Store() {
    }

    private static SharedPreferences prefs(Context c) {
        return c.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    private static SecretKey key() throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        if (ks.containsAlias(KEY)) {
            return ((KeyStore.SecretKeyEntry) ks.getEntry(KEY, null)).getSecretKey();
        }
        KeyGenerator g = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        g.init(new KeyGenParameterSpec.Builder(KEY, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build());
        return g.generateKey();
    }

    static boolean enrolled(Context c) {
        return prefs(c).contains("secret") && !server(c).isEmpty();
    }

    static String server(Context c) {
        return prefs(c).getString("server", "");
    }

    static String id(Context c) {
        return prefs(c).getString("id", "");
    }

    static String user(Context c) {
        return prefs(c).getString("user", "");
    }

    static void save(Context c, String server, String id, String user, String secret) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key());
        byte[] sealed = cipher.doFinal(secret.getBytes(StandardCharsets.UTF_8));
        prefs(c).edit()
                .putString("server", server)
                .putString("id", id)
                .putString("user", user)
                .putString("iv", Base64.encodeToString(cipher.getIV(), Base64.NO_WRAP))
                .putString("secret", Base64.encodeToString(sealed, Base64.NO_WRAP))
                .apply();
    }

    static String secret(Context c) throws Exception {
        SharedPreferences p = prefs(c);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, key(), new GCMParameterSpec(128, Base64.decode(p.getString("iv", ""), Base64.NO_WRAP)));
        return new String(cipher.doFinal(Base64.decode(p.getString("secret", ""), Base64.NO_WRAP)), StandardCharsets.UTF_8);
    }

    /** The answer to the last check, as the server gave it, and when. */
    static void last(Context c, long when, String answer) {
        prefs(c).edit().putLong("last_when", when).putString("last_answer", answer).apply();
    }

    static long lastWhen(Context c) {
        return prefs(c).getLong("last_when", 0);
    }

    static String lastAnswer(Context c) {
        return prefs(c).getString("last_answer", "");
    }

    /** Whether the server offers remote access for this phone (only the organization's own). */
    static void remote(Context c, boolean on) {
        prefs(c).edit().putBoolean("remote", on).apply();
    }

    static boolean remote(Context c) {
        return prefs(c).getBoolean("remote", false);
    }

    /** The challenge the server gave for the next check-in. */
    static void challenge(Context c, String challenge) {
        prefs(c).edit().putString("challenge", challenge == null ? "" : challenge).apply();
    }

    static String challenge(Context c) {
        return prefs(c).getString("challenge", "");
    }

    static void forget(Context c) {
        prefs(c).edit().clear().apply();
    }
}
