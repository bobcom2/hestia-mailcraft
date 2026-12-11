package app.hestiakit.devicecheck;

import android.app.admin.ConnectEvent;
import android.app.admin.DevicePolicyManager;
import android.app.admin.DnsEvent;
import android.app.admin.NetworkEvent;
import android.app.admin.SecurityLog;
import android.content.Context;
import android.os.Build;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.TimeZone;

/** Android's security and network logs, where the policy turns them on: collected when Android
 *  hands them over, kept in a file, and sent with the next check-in. The network log is summed
 *  per day, app and server; app starts per day and app. */
final class Logs {
    private static final int MAX_EVENTS = 3000;
    private static final int MAX_HOSTS = 5000;

    private Logs() {
    }

    private static File file(Context c, String name) {
        return new File(c.getFilesDir(), name);
    }

    private static synchronized JSONObject load(File f) {
        try (FileInputStream in = new FileInputStream(f)) {
            byte[] b = new byte[(int) f.length()];
            int n = 0;
            while (n < b.length) {
                int r = in.read(b, n, b.length - n);
                if (r < 0) {
                    break;
                }
                n += r;
            }
            return new JSONObject(new String(b, 0, n, StandardCharsets.UTF_8));
        } catch (Exception e) {
            return new JSONObject();
        }
    }

    private static synchronized void save(File f, JSONObject o) {
        try (FileOutputStream out = new FileOutputStream(f)) {
            out.write(o.toString().getBytes(StandardCharsets.UTF_8));
        } catch (Exception ignored) {
            // lost: the next batch is kept
        }
    }

    private static String day(long ms) {
        SimpleDateFormat f = new SimpleDateFormat("yyyy-MM-dd", Locale.ROOT);
        f.setTimeZone(TimeZone.getTimeZone("UTC"));
        return f.format(new Date(ms));
    }

    /** Android has security events ready. */
    static synchronized void security(Context c) {
        if (Build.VERSION.SDK_INT < 24 || !Owner.is(c)) {
            return;
        }
        DevicePolicyManager d = (DevicePolicyManager) c.getSystemService(Context.DEVICE_POLICY_SERVICE);
        List<SecurityLog.SecurityEvent> got = d.retrieveSecurityLogs(Owner.admin(c));
        if (got == null) {
            return;
        }
        File f = file(c, "seclog.json");
        JSONObject o = load(f);
        JSONArray ev = o.optJSONArray("e");
        if (ev == null) {
            ev = new JSONArray();
        }
        JSONObject starts = o.optJSONObject("s");
        if (starts == null) {
            starts = new JSONObject();
        }
        for (SecurityLog.SecurityEvent e : got) {
            long t = e.getTimeNanos() / 1000000L;
            Object data = e.getData();
            Object[] list = data instanceof Object[] ? (Object[]) data : new Object[]{data};
            String kind = null, text = "";
            try {
                switch (e.getTag()) {
                    case SecurityLog.TAG_KEYGUARD_DISMISSED:
                        kind = "unlock";
                        break;
                    case SecurityLog.TAG_KEYGUARD_DISMISS_AUTH_ATTEMPT:
                        if (Integer.valueOf(0).equals(list[0])) {
                            kind = "unlock_failed";
                        }
                        break;
                    case SecurityLog.TAG_KEYGUARD_SECURED:
                        kind = "locked";
                        break;
                    case SecurityLog.TAG_ADB_SHELL_INTERACTIVE:
                        kind = "adb";
                        break;
                    case SecurityLog.TAG_ADB_SHELL_CMD:
                        kind = "adb_command";
                        text = String.valueOf(list[0]);
                        break;
                    case SecurityLog.TAG_SYNC_RECV_FILE:
                    case SecurityLog.TAG_SYNC_SEND_FILE:
                        kind = "adb_file";
                        text = String.valueOf(list[0]);
                        break;
                    case SecurityLog.TAG_OS_STARTUP:
                        kind = "boot";
                        text = "verified boot " + list[0] + ", dm-verity " + (list.length > 1 ? list[1] : "");
                        break;
                    case SecurityLog.TAG_WIPE_FAILURE:
                        kind = "wipe_failed";
                        break;
                    case SecurityLog.TAG_APP_PROCESS_START: {
                        // counted per day and app, not one by one
                        String key = day(t) + " " + list[0];
                        starts.put(key, starts.optInt(key, 0) + 1);
                        break;
                    }
                    default:
                        break;
                }
                if (Build.VERSION.SDK_INT >= 28) {
                    if (e.getTag() == SecurityLog.TAG_MEDIA_MOUNT) {
                        kind = "media";
                        text = String.valueOf(list[1]);
                    } else if (e.getTag() == SecurityLog.TAG_MEDIA_UNMOUNT) {
                        kind = "media_out";
                        text = String.valueOf(list[1]);
                    } else if (e.getTag() == SecurityLog.TAG_CERT_AUTHORITY_INSTALLED) {
                        kind = "cert_added";
                        text = String.valueOf(list[1]);
                    } else if (e.getTag() == SecurityLog.TAG_CERT_AUTHORITY_REMOVED) {
                        kind = "cert_removed";
                        text = String.valueOf(list[1]);
                    }
                }
                if (kind != null && ev.length() < MAX_EVENTS) {
                    ev.put(new JSONObject().put("t", t).put("k", kind).put("x", text));
                }
            } catch (Exception ignored) {
                // an event read differently on this version: left out
            }
        }
        try {
            o.put("e", ev).put("s", starts);
        } catch (Exception ignored) {
            // can't happen
        }
        save(f, o);
    }

    /** Android has a batch of network events ready. */
    static synchronized void network(Context c, long token) {
        if (Build.VERSION.SDK_INT < 26 || !Owner.is(c)) {
            return;
        }
        DevicePolicyManager d = (DevicePolicyManager) c.getSystemService(Context.DEVICE_POLICY_SERVICE);
        List<NetworkEvent> got = d.retrieveNetworkLogs(Owner.admin(c), token);
        if (got == null) {
            return;
        }
        File f = file(c, "netlog.json");
        JSONObject o = load(f);
        for (NetworkEvent e : got) {
            String host;
            if (e instanceof DnsEvent) {
                host = ((DnsEvent) e).getHostname();
            } else if (e instanceof ConnectEvent) {
                ConnectEvent ce = (ConnectEvent) e;
                host = ce.getInetAddress().getHostAddress() + ":" + ce.getPort();
            } else {
                continue;
            }
            String key = day(e.getTimestamp()) + " " + e.getPackageName() + " " + host;
            try {
                if (o.has(key) || o.length() < MAX_HOSTS) {
                    o.put(key, o.optInt(key, 0) + 1);
                }
            } catch (Exception ignored) {
                // can't happen
            }
        }
        save(f, o);
    }

    /** What waits to be sent, added to INFO. The files are set aside as being sent; a check-in
     *  that fails sends them again next time. */
    static synchronized void addTo(Context c, JSONObject info) {
        try {
            File sec = file(c, "seclog.sending"), net = file(c, "netlog.sending");
            if (!sec.exists()) {
                file(c, "seclog.json").renameTo(sec);
            }
            if (!net.exists()) {
                file(c, "netlog.json").renameTo(net);
            }
            JSONObject s = load(sec);
            JSONArray out = s.optJSONArray("e");
            out = out == null ? new JSONArray() : out;
            JSONObject starts = s.optJSONObject("s");
            for (Iterator<String> it = starts == null ? null : starts.keys(); it != null && it.hasNext(); ) {
                String k = it.next();
                int at = k.indexOf(' ');
                SimpleDateFormat df = new SimpleDateFormat("yyyy-MM-dd", Locale.ROOT);
                df.setTimeZone(TimeZone.getTimeZone("UTC"));
                long t = df.parse(k.substring(0, at)).getTime();
                out.put(new JSONObject().put("t", t).put("k", "app_start").put("x", k.substring(at + 1) + " ×" + starts.getInt(k)));
            }
            if (out.length() > 0) {
                info.put("seclog", out);
            }
            JSONObject n = load(net);
            JSONArray hosts = new JSONArray();
            for (Iterator<String> it = n.keys(); it.hasNext(); ) {
                String k = it.next();
                String[] p = k.split(" ", 3);
                if (p.length == 3) {
                    hosts.put(new JSONObject().put("d", p[0]).put("p", p[1]).put("h", p[2]).put("c", n.getInt(k)));
                }
            }
            if (hosts.length() > 0) {
                info.put("netlog", hosts);
            }
        } catch (Exception ignored) {
            // sent next time
        }
    }

    /** The server has them. */
    static synchronized void sent(Context c) {
        file(c, "seclog.sending").delete();
        file(c, "netlog.sending").delete();
    }
}
