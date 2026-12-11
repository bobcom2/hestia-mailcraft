package app.hestiakit.devicecheck;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageInstaller;

import org.json.JSONObject;

/** What Android made of an app the server had installed or removed: told to the server. */
public class InstallReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context c, Intent intent) {
        int status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE);
        if (status == PackageInstaller.STATUS_PENDING_USER_ACTION) {
            // a device owner is not asked; should Android ask anyway, its question is shown
            @SuppressWarnings("deprecation")
            Intent ask = intent.getParcelableExtra(Intent.EXTRA_INTENT);
            if (ask != null) {
                ask.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                try {
                    c.startActivity(ask);
                } catch (Exception ignored) {
                    // left for the next time the app is open
                }
            }
            return;
        }
        long order = intent.getLongExtra("order", 0);
        boolean ok = status == PackageInstaller.STATUS_SUCCESS;
        String msg = intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE);
        String said = ok ? ("remove".equals(intent.getStringExtra("what")) ? "removed" : "installed")
                : (msg == null || msg.isEmpty() ? "Android refused (" + status + ")" : msg);
        Context a = c.getApplicationContext();
        PendingResult later = goAsync();
        new Thread(() -> {
            try {
                JSONObject body = new JSONObject().put("action", "result").put("id", Store.id(a)).put("secret", Store.secret(a))
                        .put("order", order).put("ok", ok).put("said", said);
                Api.post(Store.server(a), body);
            } catch (Exception ignored) {
                // the apps list at the next check-in shows how it went
            } finally {
                later.finish();
            }
        }).start();
    }
}
