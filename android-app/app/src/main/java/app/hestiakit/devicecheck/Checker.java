package app.hestiakit.devicecheck;

import android.content.Context;

import androidx.work.Constraints;
import androidx.work.ExistingPeriodicWorkPolicy;
import androidx.work.ExistingWorkPolicy;
import androidx.work.NetworkType;
import androidx.work.OneTimeWorkRequest;
import androidx.work.PeriodicWorkRequest;
import androidx.work.WorkManager;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.concurrent.TimeUnit;

/** Enrolling, checking in, and the check that repeats by itself. */
final class Checker {
    private static final String WORK = "check";
    private static final String NOW = "check-now";

    private Checker() {
    }

    static void enroll(Context c, String server, String code) throws Exception {
        JSONObject body = new JSONObject();
        body.put("action", "enroll");
        String clean = code.trim().toUpperCase(java.util.Locale.ROOT);
        body.put("code", clean);
        JSONObject info = Reporter.read(c);
        // the one-time code is the challenge for the first statement
        Reporter.addAttestation(info, clean);
        body.put("info", info);
        JSONObject r = Api.post(server, body);
        Store.save(c, server, r.getString("ID"), r.optString("USER"), r.getString("SECRET"));
        Store.challenge(c, r.optString("CHALLENGE"));
        Store.last(c, System.currentTimeMillis(), r.toString());
        remote(c, r);
        repeat(c, r.optInt("EVERY_HOURS", 12));
    }

    /** Server and code from the QR code a new phone was set up with: enrolled as soon as it is online. */
    static void pending(Context c, String server, String code) {
        c.getSharedPreferences("owner", Context.MODE_PRIVATE).edit()
                .putString("server", server).putString("code", code).apply();
    }

    /** A check-in as soon as the phone is online (the server asked for one, or the app became owner). */
    static void soon(Context c) {
        OneTimeWorkRequest work = new OneTimeWorkRequest.Builder(CheckWorker.class)
                .setConstraints(new Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build())
                .build();
        WorkManager.getInstance(c).enqueueUniqueWork(NOW, ExistingWorkPolicy.REPLACE, work);
    }

    /** One check-in now. A phone the server no longer knows forgets the server. */
    static void check(Context c) throws Exception {
        android.content.SharedPreferences p = c.getSharedPreferences("owner", Context.MODE_PRIVATE);
        if (!Store.enrolled(c) && !p.getString("code", "").isEmpty()) {
            String server = p.getString("server", ""), code = p.getString("code", "");
            try {
                enroll(c, server, code);
            } catch (Api.Refused e) {
                // a code that has expired is not tried again
                p.edit().remove("code").apply();
                throw e;
            }
            p.edit().remove("code").apply();
            return;
        }
        if (!Store.enrolled(c)) {
            return;
        }
        JSONObject body = new JSONObject();
        body.put("action", "check");
        body.put("id", Store.id(c));
        body.put("secret", Store.secret(c));
        JSONObject info = Reporter.read(c);
        Reporter.addAttestation(info, Store.challenge(c));
        Logs.addTo(c, info);
        body.put("info", info);
        try {
            JSONObject r = Api.post(Store.server(c), body);
            Logs.sent(c);
            Store.challenge(c, r.optString("CHALLENGE"));
            Store.last(c, System.currentTimeMillis(), r.toString());
            remote(c, r);
            managed(c, r);
        } catch (Api.Refused e) {
            if (e.gone) {
                // the server let the phone go: so does the app, as its owner
                Owner.release(c);
                stop(c);
                Tracker.forget(c);
                Store.forget(c);
                RemoteService s = RemoteService.instance;
                if (s != null) {
                    s.dropLink();
                }
            }
            throw e;
        }
    }

    /** As device owner: the policy kept, the orders carried out, and what came of each sent back. */
    private static void managed(Context c, JSONObject r) throws Exception {
        if (!Owner.is(c)) {
            Tracker.set(c, 0);
            return;
        }
        if (r.has("TRACK_EVERY")) {
            Tracker.set(c, r.optInt("TRACK_EVERY"));
        }
        JSONObject applied = Owner.apply(c, r.optJSONObject("POLICY"));
        JSONArray orders = r.optJSONArray("COMMANDS");
        JSONArray results = new JSONArray();
        Runnable later = null;
        for (int i = 0; orders != null && i < orders.length(); i++) {
            JSONObject o = orders.optJSONObject(i);
            if (o == null) {
                continue;
            }
            String what = o.optString("DO");
            JSONObject res = new JSONObject().put("id", o.optLong("ID"));
            if ("restart".equals(what) || "wipe".equals(what)) {
                // said to have started first: afterwards the phone can't answer
                res.put("ok", true).put("said", "wipe".equals(what) ? "erasing" : "restarting");
                results.put(res);
                later = () -> {
                    try {
                        Owner.run(c, what, "", 0, () -> { });
                    } catch (Exception ignored) {
                        // not allowed after all
                    }
                };
                continue;
            }
            try {
                res.put("ok", true).put("said", Owner.run(c, what, o.optString("ARG"), o.optLong("ID"), () -> { }));
            } catch (Exception e) {
                res.put("ok", false).put("said", String.valueOf(e.getMessage()));
            }
            results.put(res);
        }
        JSONObject body = new JSONObject();
        body.put("action", "done");
        body.put("id", Store.id(c));
        body.put("secret", Store.secret(c));
        body.put("applied", applied);
        body.put("results", results);
        try {
            Api.post(Store.server(c), body);
        } finally {
            if (later != null) {
                later.run();
            }
        }
        String app = r.optString("APP_SHA");
        if (!app.isEmpty()) {
            try {
                Owner.update(c, Store.server(c), app);
            } catch (Exception ignored) {
                // tried again with the next version
            }
        }
    }

    /** The server's word on remote access: the link opened or closed to match. */
    private static void remote(Context c, JSONObject r) {
        boolean on = "yes".equals(r.optString("REMOTE"));
        Store.remote(c, on);
        RemoteService s = RemoteService.instance;
        if (s != null) {
            new android.os.Handler(android.os.Looper.getMainLooper()).post(on ? s::ensureLink : s::dropLink);
        }
    }

    static void repeat(Context c, int hours) {
        PeriodicWorkRequest work = new PeriodicWorkRequest.Builder(CheckWorker.class, Math.max(1, hours), TimeUnit.HOURS)
                .setConstraints(new Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build())
                .build();
        WorkManager.getInstance(c).enqueueUniquePeriodicWork(WORK, ExistingPeriodicWorkPolicy.UPDATE, work);
    }

    static void stop(Context c) {
        WorkManager.getInstance(c).cancelUniqueWork(WORK);
    }
}
