package app.hestiakit.devicecheck;

import android.content.Context;

import androidx.annotation.NonNull;
import androidx.work.Worker;
import androidx.work.WorkerParameters;

/** Live location every 15 minutes or more: one place, found and sent. */
public class TrackWorker extends Worker {
    public TrackWorker(@NonNull Context context, @NonNull WorkerParameters params) {
        super(context, params);
    }

    @NonNull
    @Override
    public Result doWork() {
        Context c = getApplicationContext();
        if (Tracker.every(c) <= 0 || !Owner.is(c)) {
            return Result.success();
        }
        try {
            String[] p = Rules.locate(c).split(",");
            Tracker.found(c, Double.parseDouble(p[0]), Double.parseDouble(p[1]), Float.parseFloat(p[2]), Long.parseLong(p[3]), -1f);
        } catch (Exception ignored) {
            // no place this time (no signal): the next one comes at its time
        }
        Tracker.send(c);
        return Result.success();
    }
}
