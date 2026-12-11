package app.hestiakit.devicecheck;

import android.accessibilityservice.AccessibilityService;
import android.accessibilityservice.GestureDescription;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.graphics.Bitmap;
import android.graphics.Color;
import android.graphics.Path;
import android.graphics.PixelFormat;
import android.graphics.drawable.GradientDrawable;
import android.hardware.HardwareBuffer;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.provider.Settings;
import android.util.DisplayMetrics;
import android.util.TypedValue;
import android.view.Display;
import android.view.Gravity;
import android.view.WindowManager;
import android.view.accessibility.AccessibilityEvent;
import android.view.accessibility.AccessibilityNodeInfo;
import android.view.accessibility.AccessibilityWindowInfo;
import android.widget.FrameLayout;
import android.widget.TextView;

import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.util.List;
import java.util.Locale;

/** "Hestia remote access", turned on once under Accessibility. It keeps the link to the server
 *  open, and while an administrator has a session open it: starts the screen video (answering
 *  Android's "Start now?" itself), or sends pictures where video can't be had; carries out their
 *  taps, swipes and keys; and shows a red frame and a notification the whole time. */
public class RemoteService extends AccessibilityService {
    static final int NOTICE = 7;
    static final String CHANNEL = "remote";
    static volatile RemoteService instance;
    private static volatile long consentUntil;

    private final Handler main = new Handler(Looper.getMainLooper());
    private Link link;
    private String session = "";
    private String actor = "";
    private int max = 1280;
    private boolean pictures;
    private FrameLayout frame;

    // ------------------------------------------------------------------ the service

    @Override
    protected void onServiceConnected() {
        instance = this;
        ensureLink();
        Tracker.resume(this);
    }

    @Override
    public void onInterrupt() {
    }

    @Override
    public void onDestroy() {
        stopSession(null, null);
        dropLink();
        if (instance == this) {
            instance = null;
        }
        super.onDestroy();
    }

    /** Whether this service is turned on under Accessibility. */
    static boolean enabled(Context c) {
        String on = Settings.Secure.getString(c.getContentResolver(), Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES);
        String me = new ComponentName(c, RemoteService.class).flattenToString();
        return on != null && (":" + on + ":").toLowerCase(Locale.ROOT).contains(":" + me.toLowerCase(Locale.ROOT) + ":");
    }

    void ensureLink() {
        if (link == null && Store.enrolled(this) && Store.remote(this)) {
            link = new Link(this);
            link.start();
        } else if (link != null) {
            link.now();
        }
    }

    void dropLink() {
        if (link != null) {
            link.stop();
            link = null;
        }
    }

    boolean connected() {
        return link != null && link.isOpen();
    }

    void linkChanged() {
        // the app's screen shows whether it is connected; nothing to do here otherwise
    }

    // ------------------------------------------------------------------ a session

    /** Whether a remote session is open now (screenshots are allowed while it is). */
    static boolean sessionOpen() {
        RemoteService s = instance;
        return s != null && !s.session.isEmpty();
    }

    void startSession(String id, String who, int maxSide, int fps) {
        if (!session.isEmpty()) {
            stopSession(session, null);
        }
        session = id;
        try {
            Rules.capture(this, true);
        } catch (Exception ignored) {
            // not the device owner
        }
        actor = who == null || who.isEmpty() ? "an administrator" : who;
        max = Math.max(320, Math.min(1920, maxSide));
        pictures = false;
        showFrame();
        // the screen as video: Android asks first, and this service answers
        Intent ask = new Intent(this, ConsentActivity.class)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_NO_ANIMATION)
                .putExtra("session", id).putExtra("actor", actor).putExtra("max", max).putExtra("fps", fps);
        try {
            startActivity(ask);
        } catch (RuntimeException e) {
            videoRefused();
            return;
        }
        // no video after a while: pictures instead
        main.postDelayed(() -> {
            if (id.equals(session) && CaptureService.running == null && !pictures) {
                videoRefused();
            }
        }, 12_000);
    }

    /** STOP: the session the server ends, or null for any. WHY: told to the viewer, if anything. */
    void stopSession(String stop, String why) {
        if (session.isEmpty() || (stop != null && !stop.equals(session))) {
            return;
        }
        if (why != null && link != null) {
            say("ended", why);
        }
        session = "";
        try {
            Rules.capture(this, false);
        } catch (Exception ignored) {
            // not the device owner
        }
        pictures = false;
        consentUntil = 0;
        main.removeCallbacksAndMessages(null);
        stopService(new Intent(this, CaptureService.class));
        hideFrame();
        NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        if (nm != null) {
            nm.cancel(NOTICE);
        }
    }

    /** The person at the phone pressed End on the notification. */
    void endedOnPhone() {
        main.post(() -> stopSession(null, "The person at the phone ended the session."));
    }

    /** No video: pictures instead, where Android lets this service take them (Android 11 on). */
    void videoRefused() {
        main.post(() -> {
            if (session.isEmpty() || pictures) {
                return;
            }
            if (Build.VERSION.SDK_INT < 30) {
                say("note", "The phone did not share its screen, and it is too old to send pictures instead.");
                return;
            }
            pictures = true;
            stopService(new Intent(this, CaptureService.class));
            NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
            if (nm != null) {
                notices(this);
                nm.notify(NOTICE, sessionNotice(this, actor));
            }
            say("mode", "shots");
            picture(session);
        });
    }

    private void say(String key, String value) {
        if (link == null) {
            return;
        }
        try {
            JSONObject m = new JSONObject();
            m.put("session", session);
            m.put(key, value);
            link.send(m);
        } catch (Exception ignored) {
            // nothing to tell
        }
    }

    /** One picture of the screen, then the next as soon as Android allows (about three a second). */
    private void picture(String id) {
        if (!id.equals(session) || !pictures || Build.VERSION.SDK_INT < 30) {
            return;
        }
        if (link != null && link.behind() > Link.BEHIND) {
            main.postDelayed(() -> picture(id), 200);
            return;
        }
        takeScreenshot(Display.DEFAULT_DISPLAY, getMainExecutor(), new TakeScreenshotCallback() {
            @Override
            public void onSuccess(ScreenshotResult shot) {
                HardwareBuffer hb = shot.getHardwareBuffer();
                Bitmap hw = Bitmap.wrapHardwareBuffer(hb, shot.getColorSpace());
                hb.close();
                if (hw != null) {
                    Bitmap soft = hw.copy(Bitmap.Config.ARGB_8888, false);
                    hw.recycle();
                    float s = Math.min(1f, max / (float) Math.max(soft.getWidth(), soft.getHeight()));
                    Bitmap small = s < 1f ? Bitmap.createScaledBitmap(soft, Math.round(soft.getWidth() * s), Math.round(soft.getHeight() * s), true) : soft;
                    ByteArrayOutputStream out = new ByteArrayOutputStream();
                    small.compress(Bitmap.CompressFormat.JPEG, 60, out);
                    if (small != soft) {
                        small.recycle();
                    }
                    soft.recycle();
                    Link l = link;
                    if (l != null) {
                        byte[] b = out.toByteArray();
                        l.frame(Link.PICTURE, System.nanoTime() / 1000, ByteBuffer.wrap(b), b.length);
                    }
                }
                main.postDelayed(() -> picture(id), 340);
            }

            @Override
            public void onFailure(int error) {
                main.postDelayed(() -> picture(id), 500);
            }
        });
    }

    // ------------------------------------------------------------------ Android's question

    /** The screen sharing question is about to show: this service answers it for a little while. */
    static void consentAsked() {
        consentUntil = System.currentTimeMillis() + 10_000;
    }

    @Override
    public void onAccessibilityEvent(AccessibilityEvent e) {
        if (System.currentTimeMillis() > consentUntil) {
            return;
        }
        List<AccessibilityWindowInfo> windows = getWindows();
        for (AccessibilityWindowInfo w : windows) {
            AccessibilityNodeInfo root = w.getRoot();
            if (root != null && answer(root)) {
                consentUntil = 0;
                return;
            }
        }
    }

    /** True when the question was found in ROOT and its yes was pressed. */
    private boolean answer(AccessibilityNodeInfo root) {
        CharSequence pkg = root.getPackageName();
        if (pkg == null || !(pkg.toString().equals("com.android.systemui") || pkg.toString().equals("android")
                || pkg.toString().contains("systemui"))) {
            return false;
        }
        if (root.findAccessibilityNodeInfosByText(getString(R.string.app_name)).isEmpty()
                && root.findAccessibilityNodeInfosByText("Hestia").isEmpty()) {
            return false;
        }
        // older Android offers one app or the entire screen: the entire screen
        for (String t : new String[]{"Entire screen", "Share entire screen", "Full screen"}) {
            List<AccessibilityNodeInfo> n = root.findAccessibilityNodeInfosByText(t);
            if (!n.isEmpty() && n.get(0).isVisibleToUser() && !n.get(0).isSelected()) {
                click(n.get(0));
            }
        }
        List<AccessibilityNodeInfo> yes = root.findAccessibilityNodeInfosByViewId("android:id/button1");
        if (yes.isEmpty()) {
            for (String t : new String[]{"Start now", "Share screen", "Start", "Share", "Allow"}) {
                for (AccessibilityNodeInfo n : root.findAccessibilityNodeInfosByText(t)) {
                    CharSequence label = n.getText();
                    if (label != null && label.toString().trim().equalsIgnoreCase(t)) {
                        yes.add(n);
                    }
                }
                if (!yes.isEmpty()) {
                    break;
                }
            }
        }
        return !yes.isEmpty() && click(yes.get(0));
    }

    private static boolean click(AccessibilityNodeInfo n) {
        for (AccessibilityNodeInfo x = n; x != null; x = x.getParent()) {
            if (x.isClickable() && x.isEnabled()) {
                return x.performAction(AccessibilityNodeInfo.ACTION_CLICK);
            }
        }
        return false;
    }

    // ------------------------------------------------------------------ taps, swipes and keys

    void input(JSONObject m) {
        if (session.isEmpty() || !session.equals(m.optString("session"))) {
            return;
        }
        String kind = m.optString("in");
        DisplayMetrics d = new DisplayMetrics();
        ((WindowManager) getSystemService(WINDOW_SERVICE)).getDefaultDisplay().getRealMetrics(d);
        float w = d.widthPixels, h = d.heightPixels;
        switch (kind) {
            case "tap":
            case "long": {
                Path p = new Path();
                p.moveTo(clamp(m.optDouble("x")) * w, clamp(m.optDouble("y")) * h);
                gesture(p, "tap".equals(kind) ? 60 : 800);
                break;
            }
            case "swipe": {
                Path p = new Path();
                p.moveTo(clamp(m.optDouble("x1")) * w, clamp(m.optDouble("y1")) * h);
                p.lineTo(clamp(m.optDouble("x2")) * w, clamp(m.optDouble("y2")) * h);
                gesture(p, Math.max(50, Math.min(3000, m.optInt("ms", 300))));
                break;
            }
            case "key":
                key(m.optString("k"));
                break;
            case "text":
                type(m.optString("t"));
                break;
            case "want":
                if ("shots".equals(m.optString("w"))) {
                    videoRefused();
                } else if ("key".equals(m.optString("w")) && CaptureService.running != null) {
                    CaptureService.running.keyFrame();
                }
                break;
            default:
                break;
        }
    }

    private static float clamp(double v) {
        return (float) Math.max(0, Math.min(0.9999, Double.isNaN(v) ? 0 : v));
    }

    private void gesture(Path p, long ms) {
        dispatchGesture(new GestureDescription.Builder().addStroke(new GestureDescription.StrokeDescription(p, 0, ms)).build(), null, null);
    }

    private void key(String k) {
        switch (k) {
            case "back":
                performGlobalAction(GLOBAL_ACTION_BACK);
                break;
            case "home":
                performGlobalAction(GLOBAL_ACTION_HOME);
                break;
            case "recents":
                performGlobalAction(GLOBAL_ACTION_RECENTS);
                break;
            case "notifications":
                performGlobalAction(GLOBAL_ACTION_NOTIFICATIONS);
                break;
            case "lock":
                if (Build.VERSION.SDK_INT >= 28) {
                    performGlobalAction(GLOBAL_ACTION_LOCK_SCREEN);
                }
                break;
            case "backspace": {
                AccessibilityNodeInfo n = findFocus(AccessibilityNodeInfo.FOCUS_INPUT);
                String now = textOf(n);
                if (n != null && !now.isEmpty()) {
                    setText(n, now.substring(0, now.offsetByCodePoints(now.length(), -1)));
                }
                break;
            }
            case "enter": {
                AccessibilityNodeInfo n = findFocus(AccessibilityNodeInfo.FOCUS_INPUT);
                if (n != null && Build.VERSION.SDK_INT >= 30) {
                    n.performAction(AccessibilityNodeInfo.AccessibilityAction.ACTION_IME_ENTER.getId());
                } else if (n != null) {
                    setText(n, textOf(n) + "\n");
                }
                break;
            }
            default:
                break;
        }
    }

    /** Typed text goes on the end of the field that has the focus. */
    private void type(String t) {
        AccessibilityNodeInfo n = findFocus(AccessibilityNodeInfo.FOCUS_INPUT);
        if (n != null && t != null && !t.isEmpty()) {
            setText(n, textOf(n) + t);
        }
    }

    private static String textOf(AccessibilityNodeInfo n) {
        if (n == null || n.getText() == null || (Build.VERSION.SDK_INT >= 26 && n.isShowingHintText())) {
            return "";
        }
        return n.getText().toString();
    }

    private static void setText(AccessibilityNodeInfo n, String t) {
        Bundle b = new Bundle();
        b.putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, t);
        n.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, b);
    }

    // ------------------------------------------------------------------ what the person at the phone sees

    private int dp(int v) {
        return (int) TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v, getResources().getDisplayMetrics());
    }

    /** A red frame round the screen and a label, for as long as the session lasts. */
    private void showFrame() {
        hideFrame();
        frame = new FrameLayout(this);
        GradientDrawable border = new GradientDrawable();
        border.setColor(Color.TRANSPARENT);
        border.setStroke(dp(5), Color.rgb(229, 72, 77));
        frame.setBackground(border);
        TextView label = new TextView(this);
        label.setText("Remote session: " + actor);
        label.setTextColor(Color.WHITE);
        label.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        label.setBackgroundColor(Color.rgb(229, 72, 77));
        label.setPadding(dp(10), dp(3), dp(10), dp(4));
        frame.addView(label, new FrameLayout.LayoutParams(FrameLayout.LayoutParams.WRAP_CONTENT, FrameLayout.LayoutParams.WRAP_CONTENT,
                Gravity.TOP | Gravity.CENTER_HORIZONTAL));
        WindowManager.LayoutParams lp = new WindowManager.LayoutParams(
                WindowManager.LayoutParams.MATCH_PARENT, WindowManager.LayoutParams.MATCH_PARENT,
                WindowManager.LayoutParams.TYPE_ACCESSIBILITY_OVERLAY,
                WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE | WindowManager.LayoutParams.FLAG_NOT_TOUCHABLE
                        | WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN,
                PixelFormat.TRANSLUCENT);
        try {
            ((WindowManager) getSystemService(WINDOW_SERVICE)).addView(frame, lp);
        } catch (RuntimeException e) {
            frame = null;
        }
    }

    private void hideFrame() {
        if (frame != null) {
            try {
                ((WindowManager) getSystemService(WINDOW_SERVICE)).removeView(frame);
            } catch (RuntimeException ignored) {
                // already gone
            }
            frame = null;
        }
    }

    static void notices(Context c) {
        NotificationManager nm = (NotificationManager) c.getSystemService(NOTIFICATION_SERVICE);
        if (nm != null && Build.VERSION.SDK_INT >= 26 && nm.getNotificationChannel(CHANNEL) == null) {
            NotificationChannel ch = new NotificationChannel(CHANNEL, "Remote sessions", NotificationManager.IMPORTANCE_HIGH);
            ch.setDescription("Shown while an administrator sees and controls this phone");
            nm.createNotificationChannel(ch);
        }
    }

    /** The notice shown while a session is open, with End for the person at the phone. */
    static Notification sessionNotice(Context c, String who) {
        notices(c);
        PendingIntent end = PendingIntent.getService(c, 1, new Intent(c, CaptureService.class).setAction("end"),
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        PendingIntent open = PendingIntent.getActivity(c, 2, new Intent(c, MainActivity.class), PendingIntent.FLAG_IMMUTABLE);
        Notification.Builder b = Build.VERSION.SDK_INT >= 26 ? new Notification.Builder(c, CHANNEL) : new Notification.Builder(c);
        return b.setSmallIcon(android.R.drawable.ic_menu_view)
                .setContentTitle("Remote session open")
                .setContentText((who == null || who.isEmpty() ? "An administrator" : who) + " can see and control this phone.")
                .setOngoing(true)
                .setContentIntent(open)
                .addAction(new Notification.Action.Builder(null, "End", end).build())
                .build();
    }
}
