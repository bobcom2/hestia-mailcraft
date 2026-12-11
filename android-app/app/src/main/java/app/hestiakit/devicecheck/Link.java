package app.hestiakit.devicecheck;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.Network;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;

import org.json.JSONObject;

import java.nio.ByteBuffer;
import java.util.concurrent.TimeUnit;

import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.Response;
import okhttp3.WebSocket;
import okhttp3.WebSocketListener;
import okio.ByteString;

/** The phone's one open connection to the server's remote access relay (/mdm/remote/phone).
 *  It is made again by itself after a drop, sooner when the network comes back. */
final class Link extends WebSocketListener {
    /** Frames: 1 codec setup, 2 key frame, 3 other frame, 4 JPEG picture. */
    static final byte CONFIG = 1, KEY = 2, DELTA = 3, PICTURE = 4;
    /** Above this much waiting to go out, frames are left out until the connection catches up. */
    static final long BEHIND = 1_500_000;

    static volatile Link current;

    private final RemoteService svc;
    private final Handler main = new Handler(Looper.getMainLooper());
    private final OkHttpClient client = new OkHttpClient.Builder()
            .pingInterval(30, TimeUnit.SECONDS)
            .readTimeout(0, TimeUnit.MILLISECONDS)
            .connectTimeout(20, TimeUnit.SECONDS)
            .build();
    private WebSocket ws;
    private volatile boolean open;
    private boolean stopped;
    private int wait = 5;
    private ConnectivityManager.NetworkCallback net;

    Link(RemoteService svc) {
        this.svc = svc;
    }

    boolean isOpen() {
        return open;
    }

    void start() {
        current = this;
        ConnectivityManager cm = (ConnectivityManager) svc.getSystemService(Context.CONNECTIVITY_SERVICE);
        if (cm != null && Build.VERSION.SDK_INT >= 24) {
            net = new ConnectivityManager.NetworkCallback() {
                @Override
                public void onAvailable(Network n) {
                    main.post(() -> {
                        if (!open && !stopped) {
                            wait = 5;
                            connect();
                        }
                    });
                }
            };
            cm.registerDefaultNetworkCallback(net);
        }
        connect();
    }

    void stop() {
        stopped = true;
        open = false;
        main.removeCallbacksAndMessages(null);
        if (ws != null) {
            ws.close(1000, "stopped");
        }
        ConnectivityManager cm = (ConnectivityManager) svc.getSystemService(Context.CONNECTIVITY_SERVICE);
        if (cm != null && net != null) {
            try {
                cm.unregisterNetworkCallback(net);
            } catch (IllegalArgumentException ignored) {
                // not registered
            }
        }
        if (current == this) {
            current = null;
        }
    }

    /** Try again now, not after the wait: "Check now" was pressed. */
    void now() {
        if (!open && !stopped) {
            wait = 5;
            connect();
        }
    }

    private void connect() {
        if (stopped || !Store.enrolled(svc)) {
            return;
        }
        main.removeCallbacksAndMessages(null);
        if (ws != null) {
            ws.cancel();
        }
        Request req = new Request.Builder().url(Store.server(svc).replace("https://", "wss://") + "/mdm/remote/phone").build();
        ws = client.newWebSocket(req, this);
    }

    private void later() {
        if (stopped) {
            return;
        }
        main.removeCallbacksAndMessages(null);
        main.postDelayed(this::connect, wait * 1000L);
        wait = Math.min(wait * 2, 300);
    }

    @Override
    public void onOpen(WebSocket socket, Response response) {
        try {
            JSONObject hello = new JSONObject();
            hello.put("hello", "phone");
            hello.put("id", Store.id(svc));
            hello.put("secret", Store.secret(svc));
            hello.put("ready", true);
            hello.put("sdk", Build.VERSION.SDK_INT);
            socket.send(hello.toString());
        } catch (Exception e) {
            socket.close(1000, "no secret");
        }
    }

    @Override
    public void onMessage(WebSocket socket, String text) {
        JSONObject m;
        try {
            m = new JSONObject(text);
        } catch (Exception e) {
            return;
        }
        main.post(() -> {
            if (m.has("error")) {
                // refused: not this phone's to do, or not enrolled any more; tried again much later
                wait = 300;
                if ("no".equals(m.optString("REMOTE"))) {
                    Store.remote(svc, false);
                    stop();
                }
                return;
            }
            if (m.has("ok")) {
                open = true;
                wait = 5;
                svc.linkChanged();
            } else if (m.has("start")) {
                svc.startSession(m.optString("start"), m.optString("actor"), m.optInt("max", 1280), m.optInt("fps", 30));
            } else if (m.has("stop")) {
                svc.stopSession(m.optString("stop"), null);
            } else if (m.has("in")) {
                svc.input(m);
            } else if (m.has("check")) {
                // an order is waiting on the server
                Checker.soon(svc);
            }
        });
    }

    @Override
    public void onClosed(WebSocket socket, int code, String reason) {
        dropped(socket);
    }

    @Override
    public void onFailure(WebSocket socket, Throwable t, Response response) {
        dropped(socket);
    }

    private void dropped(WebSocket socket) {
        main.post(() -> {
            if (socket != ws) {
                return;
            }
            open = false;
            svc.stopSession(null, null);
            svc.linkChanged();
            later();
        });
    }

    void send(JSONObject m) {
        WebSocket s = ws;
        if (s != null && open) {
            s.send(m.toString());
        }
    }

    /** How much is waiting to go out. */
    long behind() {
        WebSocket s = ws;
        return s == null ? Long.MAX_VALUE : s.queueSize();
    }

    /** One frame: its kind, its time in microseconds, and the data. False when it was left out. */
    boolean frame(byte kind, long time, ByteBuffer data, int size) {
        WebSocket s = ws;
        if (s == null || !open || (kind == DELTA && s.queueSize() > BEHIND)) {
            return false;
        }
        byte[] b = new byte[9 + size];
        b[0] = kind;
        for (int i = 0; i < 8; i++) {
            b[1 + i] = (byte) (time >>> (56 - 8 * i));
        }
        data.get(b, 9, size);
        return s.send(ByteString.of(b));
    }
}
