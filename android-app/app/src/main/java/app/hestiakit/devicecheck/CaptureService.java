package app.hestiakit.devicecheck;

import android.app.Notification;
import android.app.Service;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.hardware.display.DisplayManager;
import android.hardware.display.VirtualDisplay;
import android.media.MediaCodec;
import android.media.MediaCodecInfo;
import android.media.MediaFormat;
import android.media.projection.MediaProjection;
import android.media.projection.MediaProjectionManager;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.IBinder;
import android.util.DisplayMetrics;
import android.view.Display;
import android.view.Surface;

import org.json.JSONArray;
import org.json.JSONObject;

import java.nio.ByteBuffer;

/** The screen as H.264 video while a session is open: Android's screen sharing draws into the
 *  encoder, and each piece it gives is sent to the relay as it comes. */
public class CaptureService extends Service {
    static volatile CaptureService running;

    private HandlerThread thread;
    private Handler h;
    private MediaProjection projection;
    private VirtualDisplay display;
    private MediaCodec codec;
    private Surface input;
    private String session = "";
    private int max = 1280, fps = 30;
    private int width, height, rotation = -1;
    private volatile boolean waitForKey;
    private DisplayManager.DisplayListener turned;

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent == null || "end".equals(intent.getAction())) {
            RemoteService s = RemoteService.instance;
            if (s != null && intent != null) {
                s.endedOnPhone();
            }
            stopSelf();
            return START_NOT_STICKY;
        }
        session = intent.getStringExtra("session");
        max = intent.getIntExtra("max", 1280);
        fps = intent.getIntExtra("fps", 30);
        Notification n = RemoteService.sessionNotice(this, intent.getStringExtra("actor"));
        if (Build.VERSION.SDK_INT >= 29) {
            startForeground(RemoteService.NOTICE, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION);
        } else {
            startForeground(RemoteService.NOTICE, n);
        }
        MediaProjectionManager mpm = (MediaProjectionManager) getSystemService(MEDIA_PROJECTION_SERVICE);
        Intent data = intent.getParcelableExtra("data");
        if (mpm == null || data == null) {
            failed("Android gave no screen");
            return START_NOT_STICKY;
        }
        try {
            projection = mpm.getMediaProjection(intent.getIntExtra("code", 0), data);
        } catch (RuntimeException e) {
            projection = null;
        }
        if (projection == null) {
            failed("Android gave no screen");
            return START_NOT_STICKY;
        }
        running = this;
        thread = new HandlerThread("capture");
        thread.start();
        h = new Handler(thread.getLooper());
        projection.registerCallback(new MediaProjection.Callback() {
            @Override
            public void onStop() {
                stopSelf();
            }
        }, h);
        h.post(this::begin);
        return START_NOT_STICKY;
    }

    private void failed(String why) {
        RemoteService s = RemoteService.instance;
        if (s != null) {
            s.videoRefused();
        }
        stopSelf();
    }

    private DisplayMetrics metrics() {
        DisplayManager dm = (DisplayManager) getSystemService(DISPLAY_SERVICE);
        Display d = dm.getDisplay(Display.DEFAULT_DISPLAY);
        DisplayMetrics m = new DisplayMetrics();
        d.getRealMetrics(m);
        rotation = d.getRotation();
        return m;
    }

    /** The video size: the screen made smaller to MAX on its long side, in steps of 16. */
    private void size(DisplayMetrics m) {
        float s = Math.min(1f, max / (float) Math.max(m.widthPixels, m.heightPixels));
        width = Math.max(16, Math.round(m.widthPixels * s / 16f) * 16);
        height = Math.max(16, Math.round(m.heightPixels * s / 16f) * 16);
    }

    private void begin() {
        try {
            DisplayMetrics m = metrics();
            size(m);
            startCodec();
            display = projection.createVirtualDisplay("hestia-remote", width, height, m.densityDpi,
                    DisplayManager.VIRTUAL_DISPLAY_FLAG_AUTO_MIRROR, input, null, h);
            told();
            // turned on its side: the video takes the new shape
            DisplayManager dm = (DisplayManager) getSystemService(DISPLAY_SERVICE);
            turned = new DisplayManager.DisplayListener() {
                @Override
                public void onDisplayAdded(int id) {
                }

                @Override
                public void onDisplayRemoved(int id) {
                }

                @Override
                public void onDisplayChanged(int id) {
                    if (id == Display.DEFAULT_DISPLAY) {
                        int was = rotation;
                        DisplayMetrics mm = metrics();
                        if (rotation != was) {
                            reshape(mm);
                        }
                    }
                }
            };
            dm.registerDisplayListener(turned, h);
            h.post(this::drain);
        } catch (Exception e) {
            failed(e.getMessage());
        }
    }

    private void startCodec() throws Exception {
        MediaFormat f = MediaFormat.createVideoFormat(MediaFormat.MIMETYPE_VIDEO_AVC, width, height);
        f.setInteger(MediaFormat.KEY_COLOR_FORMAT, MediaCodecInfo.CodecCapabilities.COLOR_FormatSurface);
        f.setInteger(MediaFormat.KEY_BIT_RATE, Math.max(1_000_000, width * height * 3));
        f.setInteger(MediaFormat.KEY_FRAME_RATE, fps);
        f.setInteger(MediaFormat.KEY_I_FRAME_INTERVAL, 2);
        // a still screen still sends a frame now and then, so a new viewer sees it
        f.setLong(MediaFormat.KEY_REPEAT_PREVIOUS_FRAME_AFTER, 250_000);
        if (Build.VERSION.SDK_INT >= 23) {
            f.setInteger(MediaFormat.KEY_PRIORITY, 0);
        }
        codec = MediaCodec.createEncoderByType(MediaFormat.MIMETYPE_VIDEO_AVC);
        codec.configure(f, null, null, MediaCodec.CONFIGURE_FLAG_ENCODE);
        input = codec.createInputSurface();
        codec.start();
    }

    private void reshape(DisplayMetrics m) {
        try {
            MediaCodec old = codec;
            Surface oldInput = input;
            size(m);
            startCodec();
            display.setSurface(input);
            display.resize(width, height, m.densityDpi);
            old.stop();
            old.release();
            oldInput.release();
            told();
        } catch (Exception e) {
            stopSelf();
        }
    }

    private void told() {
        Link l = Link.current;
        if (l == null) {
            return;
        }
        try {
            JSONObject m = new JSONObject();
            m.put("session", session);
            m.put("mode", "video");
            m.put("size", new JSONArray().put(width).put(height));
            l.send(m);
        } catch (Exception ignored) {
            // the next frame says enough
        }
    }

    /** A key frame soon: for a viewer that fell behind or just came. */
    void keyFrame() {
        MediaCodec c = codec;
        if (c != null && Build.VERSION.SDK_INT >= 19) {
            Bundle b = new Bundle();
            b.putInt(MediaCodec.PARAMETER_KEY_REQUEST_SYNC_FRAME, 0);
            try {
                c.setParameters(b);
            } catch (IllegalStateException ignored) {
                // stopping
            }
        }
    }

    private void drain() {
        MediaCodec c = codec;
        if (c == null) {
            return;
        }
        MediaCodec.BufferInfo info = new MediaCodec.BufferInfo();
        try {
            int i = c.dequeueOutputBuffer(info, 20_000);
            while (i >= 0) {
                ByteBuffer out = c.getOutputBuffer(i);
                Link l = Link.current;
                if (out != null && info.size > 0 && l != null) {
                    out.position(info.offset);
                    out.limit(info.offset + info.size);
                    byte kind = (info.flags & MediaCodec.BUFFER_FLAG_CODEC_CONFIG) != 0 ? Link.CONFIG
                            : (info.flags & MediaCodec.BUFFER_FLAG_KEY_FRAME) != 0 ? Link.KEY : Link.DELTA;
                    if (kind == Link.KEY) {
                        waitForKey = false;
                    }
                    if (kind != Link.DELTA || !waitForKey) {
                        if (!l.frame(kind, info.presentationTimeUs, out, info.size) && kind == Link.DELTA) {
                            // one left out: the ones after it make no sense until the next key frame
                            waitForKey = true;
                            keyFrame();
                        }
                    }
                }
                c.releaseOutputBuffer(i, false);
                i = c.dequeueOutputBuffer(info, 0);
            }
        } catch (IllegalStateException e) {
            // the codec was swapped or stopped
        }
        if (h != null && running == this) {
            h.post(this::drain);
        }
    }

    @Override
    public void onDestroy() {
        if (running == this) {
            running = null;
        }
        Handler hh = h;
        if (hh != null) {
            hh.post(() -> {
                try {
                    if (turned != null) {
                        ((DisplayManager) getSystemService(DISPLAY_SERVICE)).unregisterDisplayListener(turned);
                    }
                    if (display != null) {
                        display.release();
                    }
                    if (codec != null) {
                        codec.stop();
                        codec.release();
                    }
                    if (input != null) {
                        input.release();
                    }
                    if (projection != null) {
                        projection.stop();
                    }
                } catch (Exception ignored) {
                    // already gone
                }
                codec = null;
                thread.quitSafely();
            });
        }
        super.onDestroy();
    }
}
