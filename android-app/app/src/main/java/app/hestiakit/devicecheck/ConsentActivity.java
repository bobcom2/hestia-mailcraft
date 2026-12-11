package app.hestiakit.devicecheck;

import android.app.Activity;
import android.content.Intent;
import android.media.projection.MediaProjectionConfig;
import android.media.projection.MediaProjectionManager;
import android.os.Build;
import android.os.Bundle;

/** Asks Android whether the screen may be shared; the remote access service answers for the
 *  person at the phone. Then hands the answer to the capture service and goes away. */
public class ConsentActivity extends Activity {
    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        if (state != null) {
            return;
        }
        MediaProjectionManager mpm = (MediaProjectionManager) getSystemService(MEDIA_PROJECTION_SERVICE);
        if (mpm == null) {
            refused();
            return;
        }
        // the whole screen, never one app: Android 14 and newer otherwise ask which
        Intent ask = Build.VERSION.SDK_INT >= 34
                ? mpm.createScreenCaptureIntent(MediaProjectionConfig.createConfigForDefaultDisplay())
                : mpm.createScreenCaptureIntent();
        RemoteService.consentAsked();
        startActivityForResult(ask, 1);
    }

    @Override
    protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (result == RESULT_OK && data != null) {
            Intent go = new Intent(this, CaptureService.class)
                    .putExtra("code", result)
                    .putExtra("data", data)
                    .putExtras(getIntent());
            if (Build.VERSION.SDK_INT >= 26) {
                startForegroundService(go);
            } else {
                startService(go);
            }
        } else {
            refused();
            return;
        }
        finish();
        overridePendingTransition(0, 0);
    }

    private void refused() {
        RemoteService s = RemoteService.instance;
        if (s != null) {
            s.videoRefused();
        }
        finish();
    }
}
