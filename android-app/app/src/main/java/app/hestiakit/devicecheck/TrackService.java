package app.hestiakit.devicecheck;

import android.annotation.SuppressLint;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.location.Location;
import android.location.LocationListener;
import android.location.LocationManager;
import android.location.LocationRequest;
import android.os.Build;
import android.os.HandlerThread;
import android.os.IBinder;

import java.util.concurrent.Executor;

/** Live location up to every 5 minutes: the GPS kept on, each place sent, and a notice on the
 *  phone for as long as it runs, so the person holding it knows. */
public class TrackService extends Service {
    private static final String CHANNEL = "track";
    private static final int NOTICE = 7;
    private LocationManager lm;
    private HandlerThread thread;
    private int every;
    private final LocationListener heard = (Location l) -> Tracker.found(this, l.getLatitude(), l.getLongitude(), l.getAccuracy(), l.getTime(), l.hasSpeed() ? l.getSpeed() : -1f, l.hasBearing() ? l.getBearing() : -1f);

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        int want = intent != null ? intent.getIntExtra("every", 0) : Tracker.every(this);
        Notification n = notice(want);
        try {
            if (Build.VERSION.SDK_INT >= 29) {
                startForeground(NOTICE, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_LOCATION);
            } else {
                startForeground(NOTICE, n);
            }
        } catch (Exception e) {
            stopSelf();
            return START_NOT_STICKY;
        }
        if (want <= 0 || want >= Tracker.SERVICE_BELOW || !Owner.is(this)) {
            stopSelf();
            return START_NOT_STICKY;
        }
        if (want != every) {
            every = want;
            listen();
        }
        return START_STICKY;
    }

    @SuppressLint("MissingPermission")
    private void listen() {
        if (lm == null) {
            lm = (LocationManager) getSystemService(LOCATION_SERVICE);
            thread = new HandlerThread("track");
            thread.start();
        }
        lm.removeUpdates(heard);
        try {
            if (Build.VERSION.SDK_INT >= 30 && !lm.isLocationEnabled()) {
                ((android.app.admin.DevicePolicyManager) getSystemService(DEVICE_POLICY_SERVICE)).setLocationEnabled(Owner.admin(this), true);
            }
        } catch (Exception ignored) {
            // left as it is
        }
        long ms = every * 1000L;
        try {
            if (Build.VERSION.SDK_INT >= 31) {
                String provider = lm.getAllProviders().contains(LocationManager.FUSED_PROVIDER) ? LocationManager.FUSED_PROVIDER : LocationManager.GPS_PROVIDER;
                LocationRequest req = new LocationRequest.Builder(ms).setQuality(LocationRequest.QUALITY_HIGH_ACCURACY)
                        .setMinUpdateIntervalMillis(ms).build();
                Executor on = (r) -> new android.os.Handler(thread.getLooper()).post(r);
                lm.requestLocationUpdates(provider, req, on, heard);
            } else {
                String provider = lm.isProviderEnabled(LocationManager.GPS_PROVIDER) ? LocationManager.GPS_PROVIDER : LocationManager.NETWORK_PROVIDER;
                lm.requestLocationUpdates(provider, ms, 0f, heard, thread.getLooper());
            }
        } catch (Exception e) {
            // no permission or no provider: nothing to keep running for
            stopSelf();
        }
    }

    @Override
    public void onDestroy() {
        if (lm != null) {
            lm.removeUpdates(heard);
        }
        if (thread != null) {
            thread.quitSafely();
        }
        super.onDestroy();
    }

    private Notification notice(int n) {
        NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        if (nm != null && Build.VERSION.SDK_INT >= 26 && nm.getNotificationChannel(CHANNEL) == null) {
            NotificationChannel ch = new NotificationChannel(CHANNEL, "Location shared", NotificationManager.IMPORTANCE_LOW);
            ch.setDescription("Shown while this phone tells its organization where it is");
            nm.createNotificationChannel(ch);
        }
        PendingIntent open = PendingIntent.getActivity(this, 3, new Intent(this, MainActivity.class), PendingIntent.FLAG_IMMUTABLE);
        Notification.Builder b = Build.VERSION.SDK_INT >= 26 ? new Notification.Builder(this, CHANNEL) : new Notification.Builder(this);
        return b.setSmallIcon(android.R.drawable.ic_menu_mylocation)
                .setContentTitle("Location shared")
                .setContentText("This phone tells its organization where it is, " + Tracker.words(n) + ".")
                .setOngoing(true)
                .setContentIntent(open)
                .build();
    }
}
