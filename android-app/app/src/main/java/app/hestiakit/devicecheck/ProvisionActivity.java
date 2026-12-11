package app.hestiakit.devicecheck;

import android.app.Activity;
import android.app.admin.DevicePolicyManager;
import android.content.Intent;
import android.os.Bundle;
import android.os.PersistableBundle;

/** Asked by Android while a new phone is set up from the dashboard's QR code: the phone is to be
 *  wholly managed, and afterwards it enrolls with the server and code the QR code carried. */
public class ProvisionActivity extends Activity {
    @Override
    protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        Intent in = getIntent();
        String action = in == null ? "" : String.valueOf(in.getAction());
        if (DevicePolicyManager.ACTION_GET_PROVISIONING_MODE.equals(action)) {
            Intent out = new Intent();
            out.putExtra(DevicePolicyManager.EXTRA_PROVISIONING_MODE, DevicePolicyManager.PROVISIONING_MODE_FULLY_MANAGED_DEVICE);
            setResult(RESULT_OK, out);
        } else {
            PersistableBundle extras = in == null ? null
                    : in.getParcelableExtra(DevicePolicyManager.EXTRA_PROVISIONING_ADMIN_EXTRAS_BUNDLE);
            if (extras != null) {
                Checker.pending(this, extras.getString("server", ""), extras.getString("code", ""));
            }
            Owner.grantSelf(this);
            Checker.soon(this);
            setResult(RESULT_OK);
        }
        finish();
    }
}
