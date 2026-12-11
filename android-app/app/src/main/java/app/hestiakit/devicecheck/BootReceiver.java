package app.hestiakit.devicecheck;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

/** After the phone starts or the app is updated: live location goes on as it was. */
public class BootReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context c, Intent intent) {
        String a = intent.getAction();
        if (Intent.ACTION_BOOT_COMPLETED.equals(a) || Intent.ACTION_MY_PACKAGE_REPLACED.equals(a)) {
            Tracker.resume(c);
        }
    }
}
