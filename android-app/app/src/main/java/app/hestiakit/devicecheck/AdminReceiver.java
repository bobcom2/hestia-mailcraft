package app.hestiakit.devicecheck;

import android.app.admin.DeviceAdminReceiver;
import android.content.Context;
import android.content.Intent;

/** The app as the phone's device owner. Made owner either over USB
 *  (adb shell dpm set-device-owner app.hestiakit.devicecheck/.AdminReceiver)
 *  or by scanning the dashboard's QR code during a new phone's first setup. */
public class AdminReceiver extends DeviceAdminReceiver {
    static final String INSTALLED = "app.hestiakit.devicecheck.INSTALLED";

    @Override
    public void onEnabled(Context c, Intent intent) {
        Owner.grantSelf(c);
        Checker.soon(c);
    }

    @Override
    public void onSecurityLogsAvailable(Context c, Intent intent) {
        Logs.security(c);
    }

    @Override
    public void onNetworkLogsAvailable(Context c, Intent intent, long batchToken, int networkLogsCount) {
        Logs.network(c, batchToken);
    }

    @Override
    public void onReceive(Context c, Intent intent) {
        if (INSTALLED.equals(intent.getAction())) {
            // an update put in place by the app itself: nothing to show
            return;
        }
        super.onReceive(c, intent);
    }
}
