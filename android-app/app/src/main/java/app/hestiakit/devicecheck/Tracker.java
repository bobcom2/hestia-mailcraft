package app.hestiakit.devicecheck;

import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.os.Build;

import androidx.work.Constraints;
import androidx.work.ExistingPeriodicWorkPolicy;
import androidx.work.NetworkType;
import androidx.work.PeriodicWorkRequest;
import androidx.work.WorkManager;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

/** Live location: the phone says where it is by itself, as often as the server asks (only as the
 *  device owner of an organization's phone). Up to every 5 minutes a foreground service with its
 *  notice keeps the GPS on; every 15 minutes or more is a job Android runs when it can. */
final class Tracker {
    private static final String PREFS = "track";
    private static final String WORK = "track";
    /** Below this, the foreground service; from it, the job. */
    static final int SERVICE_BELOW = 900;
    private static final int MAX_WAITING = 500;
    private static final ExecutorService SEND = Executors.newSingleThreadExecutor();

    private Tracker() {
    }

    private static SharedPreferences prefs(Context c) {
        return c.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    static int every(Context c) {
        return prefs(c).getInt("every", 0);
    }

    static String words(int n) {
        if (n <= 0) {
            return "off";
        }
        if (n == 1) {
            return "every second";
        }
        if (n < 60) {
            return "every " + n + " seconds";
        }
        if (n < 3600) {
            return n == 60 ? "every minute" : "every " + n / 60 + " minutes";
        }
        return "every " + n / 3600 + " hours";
    }

    /** How often, as the server said (0: not at all). */
    static void set(Context c, int every) {
        every = Math.max(0, every);
        if (every != every(c)) {
            prefs(c).edit().putInt("every", every).apply();
        }
        resume(c);
    }

    /** Started again as it was (after a restart of the phone or the app). */
    static void resume(Context c) {
        Context a = c.getApplicationContext();
        int every = every(a);
        boolean on = every > 0 && Owner.is(a);
        Intent svc = new Intent(a, TrackService.class);
        if (!on || every >= SERVICE_BELOW) {
            a.stopService(svc);
        }
        if (!on || every < SERVICE_BELOW) {
            WorkManager.getInstance(a).cancelUniqueWork(WORK);
        }
        if (!on) {
            return;
        }
        Owner.grantSelf(a);
        if (every < SERVICE_BELOW) {
            svc.putExtra("every", every);
            try {
                if (Build.VERSION.SDK_INT >= 26) {
                    a.startForegroundService(svc);
                } else {
                    a.startService(svc);
                }
            } catch (Exception ignored) {
                // not allowed now: tried again at the next check-in
            }
        } else {
            PeriodicWorkRequest work = new PeriodicWorkRequest.Builder(TrackWorker.class, every, TimeUnit.SECONDS)
                    .setConstraints(new Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build())
                    .build();
            WorkManager.getInstance(a).enqueueUniquePeriodicWork(WORK, ExistingPeriodicWorkPolicy.UPDATE, work);
        }
    }

    /** One place: kept, then everything waiting is sent (in the background). SPEED in m/s, below 0 when not measured. */
    static void found(Context c, double lat, double lon, float accuracy, long timeMs, float speed) {
        found(c, lat, lon, accuracy, timeMs, speed, -1f);
    }

    /** BEARING in degrees from north, below 0 when not measured. */
    static void found(Context c, double lat, double lon, float accuracy, long timeMs, float speed, float bearing) {
        Context a = c.getApplicationContext();
        synchronized (Tracker.class) {
            try {
                JSONArray waiting = new JSONArray(prefs(a).getString("waiting", "[]"));
                JSONObject p = new JSONObject().put("t", timeMs).put("lat", lat).put("lon", lon).put("acc", Math.round(accuracy));
                if (speed >= 0) {
                    p.put("spd", Math.round(speed * 10) / 10.0);
                }
                if (bearing >= 0) {
                    p.put("brg", Math.round(bearing));
                }
                waiting.put(p);
                JSONArray keep = new JSONArray();
                for (int i = Math.max(0, waiting.length() - MAX_WAITING); i < waiting.length(); i++) {
                    keep.put(waiting.get(i));
                }
                prefs(a).edit().putString("waiting", keep.toString()).apply();
            } catch (Exception ignored) {
                return;
            }
        }
        SEND.execute(() -> send(a));
    }

    /** What waits goes to the server; kept for next time if it can't. */
    static void send(Context c) {
        if (!Store.enrolled(c)) {
            return;
        }
        JSONArray waiting;
        synchronized (Tracker.class) {
            try {
                waiting = new JSONArray(prefs(c).getString("waiting", "[]"));
            } catch (Exception e) {
                waiting = new JSONArray();
            }
        }
        if (waiting.length() == 0) {
            return;
        }
        try {
            JSONObject body = new JSONObject();
            body.put("action", "place");
            body.put("id", Store.id(c));
            body.put("secret", Store.secret(c));
            body.put("places", waiting);
            JSONObject r = Api.post(Store.server(c), body);
            synchronized (Tracker.class) {
                // places found while this was on its way stay
                JSONArray now = new JSONArray(prefs(c).getString("waiting", "[]"));
                JSONArray rest = new JSONArray();
                for (int i = waiting.length(); i < now.length(); i++) {
                    rest.put(now.get(i));
                }
                prefs(c).edit().putString("waiting", rest.toString()).apply();
            }
            if (r.has("TRACK_EVERY") && r.optInt("TRACK_EVERY") != every(c)) {
                set(c, r.optInt("TRACK_EVERY"));
            }
        } catch (Api.Refused e) {
            // the server won't have them (no longer followed, or not enrolled): not sent again
            prefs(c).edit().remove("waiting").apply();
        } catch (Exception ignored) {
            // offline: sent with the next place
        }
    }

    static void forget(Context c) {
        prefs(c).edit().clear().apply();
        resume(c);
    }
}
