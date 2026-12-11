package app.hestiakit.devicecheck;

import android.Manifest;
import android.app.Activity;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.PowerManager;
import android.provider.Settings;
import android.content.Intent;
import android.graphics.Typeface;
import android.net.Uri;
import android.os.Bundle;
import android.text.InputType;
import android.text.format.DateUtils;
import android.util.TypedValue;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/** One screen: enroll this phone, or see what it last reported and whether it keeps to the policy. */
public class MainActivity extends Activity {
    private final ExecutorService bg = Executors.newSingleThreadExecutor();
    private LinearLayout page;
    private boolean busy;

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        ScrollView scroll = new ScrollView(this);
        scroll.setFitsSystemWindows(true);
        page = new LinearLayout(this);
        page.setOrientation(LinearLayout.VERTICAL);
        int pad = dp(20);
        page.setPadding(pad, pad, pad, pad);
        scroll.addView(page);
        setContentView(scroll);
        show(getIntent());
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        show(intent);
    }

    @Override
    protected void onResume() {
        super.onResume();
        // back from Android's settings: show the remote access steps as they now stand
        if (Store.enrolled(this) && !busy) {
            showEnrolled(null);
        }
    }

    @Override
    protected void onDestroy() {
        bg.shutdownNow();
        super.onDestroy();
    }

    private void show(Intent intent) {
        Uri link = intent == null ? null : intent.getData();
        if (Store.enrolled(this)) {
            if (link != null) {
                say("This phone is already enrolled. To enroll it with another code, first press “Stop checking” below.");
            }
            showEnrolled(null);
        } else {
            showEnroll(link == null ? "" : link.getQueryParameter("server"), link == null ? "" : link.getQueryParameter("code"), null);
        }
    }

    // ------------------------------------------------------------------ not enrolled yet

    private void showEnroll(String server, String code, String error) {
        page.removeAllViews();
        title("Enroll this phone");
        text("Get a code under Devices, Enroll a device, in the security dashboard, then open the link it gives on this phone: "
                + "the enroll page has a button that fills in both boxes below. Or type them.");
        if (error != null) {
            alert(error);
        }
        label("Server");
        EditText srv = field(server == null ? "" : server, "https://panel.example.com:2083", InputType.TYPE_TEXT_VARIATION_URI);
        label("Code");
        EditText cd = field(code == null ? "" : code, "10 letters and digits", InputType.TYPE_TEXT_FLAG_CAP_CHARACTERS);
        heading("What this app reads and sends");
        text("Maker, model and Android version; the date of the last security update; whether there is a screen lock and the "
                + "storage is encrypted; whether USB debugging is on; signs of rooting; memory and storage size; and the "
                + "security chip's own signed statement on whether the bootloader is locked and the system unchanged.\n\n"
                + "Not read: location, contacts, messages, photos, files, the IMEI, the serial number, or which apps are installed. "
                + "The app can't lock, erase or change anything on this phone.\n\n"
                + "It checks in by itself every 12 hours while the phone is online.");
        Button go = button("Enroll this phone");
        go.setOnClickListener(v -> {
            String s = Api.server(srv.getText().toString());
            String c = cd.getText().toString().replaceAll("[^A-Za-z0-9]", "");
            if (s.isEmpty()) {
                showEnroll(srv.getText().toString(), c, "The server is the panel's address, beginning with https://");
                return;
            }
            if (c.length() < 6) {
                showEnroll(s, c, "The code is the one shown in the security dashboard.");
                return;
            }
            work(() -> {
                Checker.enroll(this, s, c);
                return null;
            }, r -> showEnrolled("Enrolled. This phone now shows in the security dashboard."), e -> showEnroll(s, c, e));
        });
    }

    // ------------------------------------------------------------------ enrolled

    private void showEnrolled(String note) {
        page.removeAllViews();
        title("This phone is enrolled");
        text("For " + Store.user(this) + " at " + Store.server(this).replace("https://", ""));
        if (Owner.is(this)) {
            text("Managed by your organization: it keeps this phone to the device policy, and can lock, restart or erase it.");
        }
        if (note != null) {
            say(note);
        }
        long when = Store.lastWhen(this);
        heading("Last check");
        text(when == 0 ? "Not yet." : DateUtils.getRelativeTimeSpanString(when, System.currentTimeMillis(), DateUtils.MINUTE_IN_MILLIS).toString());
        try {
            String a = Store.lastAnswer(this);
            if (!a.isEmpty()) {
                JSONObject r = new JSONObject(a);
                String word = r.optString("COMPLIANCE");
                text("ok".equals(word) ? "It keeps to the device policy."
                        : "grace".equals(word) || "failing".equals(word) ? "It does not keep to the device policy:"
                        : "Not everything the policy asks for could be checked.");
                String chip = r.optString("CHIP");
                if (!chip.isEmpty() && !"none".equals(chip)) {
                    text("Security chip: " + ("locked".equals(chip) ? "the bootloader is locked and the system is unchanged."
                            : "unlocked".equals(chip) ? "the bootloader is unlocked or the system was changed."
                            : "its statement could not be checked" + (r.optString("CHIP_WHY").isEmpty() ? "." : " (" + r.optString("CHIP_WHY") + ").")));
                }
                JSONArray fails = r.optJSONArray("FAILS");
                for (int i = 0; fails != null && i < fails.length(); i++) {
                    JSONObject f = fails.getJSONObject(i);
                    TextView t = text("• " + f.optString("WHAT") + (f.optString("FIX").isEmpty() ? "" : "\n   " + f.optString("FIX")));
                    t.setTypeface(Typeface.DEFAULT_BOLD);
                }
            }
        } catch (Exception ignored) {
            // an old answer that can't be read is left out
        }
        heading("What it reports now");
        try {
            JSONObject o = Reporter.read(this);
            text(o.optString("maker") + " " + o.optString("model_code") + ", Android " + o.optString("os_version")
                    + "\nSecurity update: " + o.optString("patch")
                    + "\nScreen lock: " + (o.optBoolean("screen_lock") ? "yes" : "no")
                    + "\nStorage encrypted: " + ("active".equals(o.optString("encryption")) || "per_user".equals(o.optString("encryption")) ? "yes" : "no")
                    + "\nUSB debugging: " + (o.optBoolean("usb_debug") ? "on" : "off")
                    + "\nSigns of rooting: " + (o.getJSONArray("su_paths").length() + o.getJSONArray("root_apps").length() > 0
                    || o.optString("build_tags").contains("test-keys") ? "found" : "none found"));
        } catch (Exception e) {
            text("It could not be read: " + e.getMessage());
        }
        updateStep();
        if (Store.remote(this)) {
            remoteSteps();
        }
        Button now = button("Check now");
        now.setOnClickListener(v -> work(() -> {
            Checker.check(this);
            return null;
        }, r -> showEnrolled("Checked."), e -> {
            if (Store.enrolled(this)) {
                showEnrolled(e);
            } else {
                showEnroll("", "", e);
            }
        }));
        Button stop = button("Stop checking");
        stop.setOnClickListener(v -> {
            Checker.stop(this);
            Store.forget(this);
            showEnroll("", "", "This phone no longer checks in. Its record stays in the security dashboard until an administrator retires it.");
        });
    }

    // ------------------------------------------------------------------ updates

    /** A newer app on the server (its last answer says which): offered here, with one button. */
    private void updateStep() {
        String want = "", version = "";
        try {
            JSONObject r = new JSONObject(Store.lastAnswer(this));
            want = r.optString("APP_SHA");
            version = r.optString("APP_VERSION");
        } catch (Exception ignored) {
            // no answer yet
        }
        String mine = "";
        try {
            mine = getPackageManager().getPackageInfo(getPackageName(), 0).versionName;
        } catch (Exception ignored) {
            // can't happen for our own package
        }
        if (want.isEmpty() || want.equalsIgnoreCase(Owner.mySha(this))) {
            heading("App version");
            text(mine + (want.isEmpty() ? "" : ", the newest the server has.") + " Check now also looks for a newer one.");
            return;
        }
        heading("Update");
        text((version.isEmpty() ? "A new version" : "Version " + version) + " of the app is ready on the server. This phone has " + mine + ".");
        final String sha = want;
        Button up = button("Update now");
        up.setOnClickListener(v -> {
            if (!Owner.is(this) && Build.VERSION.SDK_INT >= 26 && !getPackageManager().canRequestPackageInstalls()) {
                say("First allow this app to install updates: turn on “Allow from this source”, then come back and press Update now again.");
                startActivity(new Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:" + getPackageName())));
                return;
            }
            work(() -> Owner.update(this, Store.server(this), sha, true),
                    r -> say(Owner.is(this) ? "Updating. The app restarts by itself in a moment."
                            : "Android asks you to confirm the update."),
                    this::say);
        });
    }

    // ------------------------------------------------------------------ remote access

    /** The steps that let an administrator see and control this phone, and where they stand. */
    private void remoteSteps() {
        heading("Remote access");
        text("Your organization can see and control this phone's screen from the security dashboard, for support. While it does, "
                + "the phone shows a red frame and a notification with End, and each session is written to the phone's history.");
        boolean on = RemoteService.enabled(this);
        boolean told = Build.VERSION.SDK_INT < 33 || checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED;
        PowerManager pm = (PowerManager) getSystemService(POWER_SERVICE);
        boolean free = pm == null || pm.isIgnoringBatteryOptimizations(getPackageName());
        RemoteService s = RemoteService.instance;
        text((on ? "✓ " : "1. ") + "Turned on under Accessibility" + (on ? "" : ": not yet")
                + "\n" + (told ? "✓ " : "2. ") + "Notifications allowed" + (told ? "" : ": not yet")
                + "\n" + (free ? "✓ " : "3. ") + "Allowed to run in the background" + (free ? "" : ": not yet")
                + (on ? "\n" + (s != null && s.connected() ? "✓ Connected to the server" : "Not connected to the server right now") : ""));
        if (!on) {
            if (Build.VERSION.SDK_INT >= 33) {
                text("Android first blocks this for an app from outside the Play Store. Open the app's info, tap ⋮ (top right), then "
                        + "\"Allow restricted settings\". Then turn on \"Hestia remote access\" under Accessibility.");
                Button info = button("Open the app's info");
                info.setOnClickListener(v -> startActivity(new android.content.Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                        Uri.parse("package:" + getPackageName()))));
            }
            Button acc = button("Open Accessibility settings");
            acc.setOnClickListener(v -> startActivity(new android.content.Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS)));
        }
        if (!told) {
            Button n = button("Allow notifications");
            n.setOnClickListener(v -> requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, 1));
        }
        if (!free) {
            Button b = button("Let it run in the background");
            b.setOnClickListener(v -> startActivity(new android.content.Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
                    Uri.parse("package:" + getPackageName()))));
        }
    }

    // ------------------------------------------------------------------ helpers

    private interface Job {
        Object run() throws Exception;
    }

    private interface Then {
        void run(Object r);
    }

    private interface Else {
        void run(String error);
    }

    private void work(Job job, Then then, Else otherwise) {
        if (busy) {
            return;
        }
        busy = true;
        say("Working…");
        bg.execute(() -> {
            Object r = null;
            String err = null;
            try {
                r = job.run();
            } catch (java.io.IOException e) {
                err = "The server could not be reached. Check the address and that the phone is online. (" + e.getMessage() + ")";
            } catch (Exception e) {
                err = e.getMessage() == null ? e.toString() : e.getMessage();
            }
            final Object res = r;
            final String error = err;
            runOnUiThread(() -> {
                busy = false;
                if (isFinishing()) {
                    return;
                }
                if (error == null) {
                    then.run(res);
                } else {
                    otherwise.run(error);
                }
            });
        });
    }

    private int dp(int v) {
        return (int) TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v, getResources().getDisplayMetrics());
    }

    private TextView add(TextView t, int sp, int top) {
        t.setTextSize(TypedValue.COMPLEX_UNIT_SP, sp);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(top);
        page.addView(t, lp);
        return t;
    }

    private void title(String s) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setTypeface(Typeface.DEFAULT_BOLD);
        add(t, 24, 0);
    }

    private void heading(String s) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setTypeface(Typeface.DEFAULT_BOLD);
        add(t, 17, 20);
    }

    private TextView text(String s) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setTextIsSelectable(true);
        return add(t, 15, 8);
    }

    private void label(String s) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setTypeface(Typeface.DEFAULT_BOLD);
        add(t, 14, 16);
    }

    private void alert(String s) {
        TextView t = text(s);
        t.setTypeface(Typeface.DEFAULT_BOLD);
        t.setTextColor(0xFFC62828);
        t.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
    }

    private void say(String s) {
        TextView t = text(s);
        t.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
    }

    private EditText field(String value, String hint, int kind) {
        EditText e = new EditText(this);
        e.setText(value);
        e.setHint(hint);
        e.setSingleLine(true);
        e.setInputType(InputType.TYPE_CLASS_TEXT | kind);
        e.setMinHeight(dp(48));
        add(e, 16, 4);
        return e;
    }

    private Button button(String s) {
        Button b = new Button(this);
        b.setText(s);
        b.setAllCaps(false);
        b.setMinHeight(dp(48));
        add(b, 16, 16);
        return b;
    }
}
