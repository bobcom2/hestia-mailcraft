package app.hestiakit.devicecheck;

import org.json.JSONException;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URL;
import java.nio.charset.StandardCharsets;

import javax.net.ssl.HttpsURLConnection;

/** The one page of the panel the app talks to: /mdm/app.php, over HTTPS only. */
final class Api {
    /** A refusal from the server. GONE: the phone is no longer enrolled there. */
    static final class Refused extends Exception {
        final boolean gone;

        Refused(String text, boolean gone) {
            super(text);
            this.gone = gone;
        }
    }

    private Api() {
    }

    /** "https://host" or "https://host:port" from what was typed or given, or "" if it is not that. */
    static String server(String typed) {
        String s = typed == null ? "" : typed.trim().toLowerCase(java.util.Locale.ROOT);
        if (s.startsWith("https://")) {
            s = s.substring(8);
        } else if (s.contains("://")) {
            return "";
        }
        while (s.endsWith("/")) {
            s = s.substring(0, s.length() - 1);
        }
        return s.matches("[a-z0-9.-]{1,253}(:[0-9]{1,5})?") && s.contains(".") ? "https://" + s : "";
    }

    /** The same request, its answer written to TO (an app the server hands over). */
    static void download(String server, JSONObject body, java.io.File to) throws IOException, Refused {
        HttpsURLConnection http = (HttpsURLConnection) new URL(server + "/mdm/app.php").openConnection();
        http.setConnectTimeout(20000);
        http.setReadTimeout(120000);
        http.setRequestMethod("POST");
        http.setDoOutput(true);
        http.setInstanceFollowRedirects(false);
        http.setRequestProperty("Content-Type", "application/json; charset=utf-8");
        byte[] out = body.toString().getBytes(StandardCharsets.UTF_8);
        http.setFixedLengthStreamingMode(out.length);
        try (OutputStream os = http.getOutputStream()) {
            os.write(out);
        }
        int code = http.getResponseCode();
        String type = String.valueOf(http.getContentType());
        if (code != 200 || !type.startsWith("application/vnd.android.package-archive")) {
            http.disconnect();
            throw new Refused("the server did not hand over the app (" + code + ")", false);
        }
        try (InputStream in = http.getInputStream(); OutputStream o = new java.io.FileOutputStream(to)) {
            byte[] b = new byte[65536];
            for (int n; (n = in.read(b)) > 0; ) {
                o.write(b, 0, n);
            }
        } finally {
            http.disconnect();
        }
    }

    static JSONObject post(String server, JSONObject body) throws IOException, JSONException, Refused {
        HttpsURLConnection http = (HttpsURLConnection) new URL(server + "/mdm/app.php").openConnection();
        http.setConnectTimeout(20000);
        http.setReadTimeout(40000);
        http.setRequestMethod("POST");
        http.setDoOutput(true);
        http.setInstanceFollowRedirects(false);
        http.setRequestProperty("Content-Type", "application/json; charset=utf-8");
        http.setRequestProperty("Accept", "application/json");
        byte[] out = body.toString().getBytes(StandardCharsets.UTF_8);
        http.setFixedLengthStreamingMode(out.length);
        try (OutputStream os = http.getOutputStream()) {
            os.write(out);
        }
        int code = http.getResponseCode();
        InputStream in = code < 400 ? http.getInputStream() : http.getErrorStream();
        String text = "";
        if (in != null) {
            try (InputStream is = in) {
                ByteArrayOutputStream buf = new ByteArrayOutputStream();
                byte[] b = new byte[8192];
                int n;
                while ((n = is.read(b)) > 0 && buf.size() < 65536) {
                    buf.write(b, 0, n);
                }
                text = buf.toString("UTF-8");
            }
        }
        http.disconnect();
        JSONObject r;
        try {
            r = new JSONObject(text);
        } catch (JSONException e) {
            throw new IOException("The server gave an answer the app can't read (" + code + ").");
        }
        if (code != 200 || r.has("error")) {
            throw new Refused(r.optString("error", "The server refused (" + code + ")."), "yes".equals(r.optString("GONE")));
        }
        return r;
    }
}
