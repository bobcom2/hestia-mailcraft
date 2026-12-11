package app.hestiakit.devicecheck;

import android.content.Context;

import androidx.annotation.NonNull;
import androidx.work.Worker;
import androidx.work.WorkerParameters;

import java.io.IOException;

/** The check that runs by itself, every 12 hours when the phone is online. */
public class CheckWorker extends Worker {
    public CheckWorker(@NonNull Context context, @NonNull WorkerParameters params) {
        super(context, params);
    }

    @NonNull
    @Override
    public Result doWork() {
        try {
            Checker.check(getApplicationContext());
            return Result.success();
        } catch (IOException e) {
            // no network or the server is away: try again soon
            return getRunAttemptCount() < 5 ? Result.retry() : Result.failure();
        } catch (Exception e) {
            return Result.failure();
        }
    }
}
