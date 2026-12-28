package com.entowire.app;

import android.Manifest;
import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.ImageFormat;
import android.hardware.camera2.CameraAccessException;
import android.hardware.camera2.CameraCaptureSession;
import android.hardware.camera2.CameraCharacteristics;
import android.hardware.camera2.CameraDevice;
import android.hardware.camera2.CameraManager;
import android.hardware.camera2.CaptureRequest;
import android.hardware.camera2.params.StreamConfigurationMap;
import android.media.Image;
import android.media.ImageReader;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.HandlerThread;
import android.util.Size;
import android.view.Gravity;
import android.view.SurfaceHolder;
import android.view.SurfaceView;
import android.view.View;
import android.widget.FrameLayout;
import android.widget.TextView;

import com.google.zxing.BarcodeFormat;
import com.google.zxing.BinaryBitmap;
import com.google.zxing.DecodeHintType;
import com.google.zxing.MultiFormatReader;
import com.google.zxing.PlanarYUVLuminanceSource;
import com.google.zxing.Result;
import com.google.zxing.common.HybridBinarizer;

import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;

/**
 * Reads an invitation's QR code: its ento:// address. Returns the address to the
 * caller, which joins with it. Only the camera's picture is read, on the
 * phone; nothing else is kept.
 */
public class ScanActivity extends Activity implements SurfaceHolder.Callback {
    private static final int ASK_CAMERA = 1;

    private SurfaceView view;
    private TextView hint;
    private HandlerThread thread;
    private Handler bg;
    private CameraDevice camera;
    private CameraCaptureSession session;
    private ImageReader reader;
    private boolean surfaceReady, done;
    private final MultiFormatReader decoder = new MultiFormatReader();

    @Override
    protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        Map<DecodeHintType, Object> hints = new EnumMap<>(DecodeHintType.class);
        hints.put(DecodeHintType.POSSIBLE_FORMATS, List.of(BarcodeFormat.QR_CODE));
        decoder.setHints(hints);
        FrameLayout root = new FrameLayout(this);
        root.setFitsSystemWindows(true);
        root.setBackgroundColor(0xff000000);
        view = new SurfaceView(this);
        root.addView(view);
        hint = new TextView(this);
        hint.setText(R.string.scan_hint);
        hint.setPadding(32, 32, 32, 32);
        hint.setBackgroundColor(0x99000000);
        hint.setTextColor(0xffffffff);
        root.addView(hint, new FrameLayout.LayoutParams(FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.WRAP_CONTENT, Gravity.BOTTOM));
        setContentView(root);
        view.getHolder().addCallback(this);
    }

    @Override
    protected void onResume() {
        super.onResume();
        thread = new HandlerThread("scan");
        thread.start();
        bg = new Handler(thread.getLooper());
        if (checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.CAMERA}, ASK_CAMERA);
        } else {
            open();
        }
    }

    @Override
    protected void onPause() {
        close();
        thread.quitSafely();
        super.onPause();
    }

    @Override
    public void onRequestPermissionsResult(int request, String[] perms, int[] results) {
        if (request == ASK_CAMERA && results.length > 0 && results[0] == PackageManager.PERMISSION_GRANTED) {
            open();
        } else {
            hint.setText(R.string.scan_no_camera);
        }
    }

    @Override
    public void surfaceCreated(SurfaceHolder h) {
        surfaceReady = true;
        open();
    }

    @Override
    public void surfaceChanged(SurfaceHolder h, int format, int width, int height) {
    }

    @Override
    public void surfaceDestroyed(SurfaceHolder h) {
        surfaceReady = false;
        close();
    }

    /** Opens the back camera once the surface is there and the camera allowed. */
    private void open() {
        if (camera != null || !surfaceReady || bg == null
                || checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
            return;
        }
        CameraManager cm = (CameraManager) getSystemService(Context.CAMERA_SERVICE);
        try {
            String id = null;
            for (String c : cm.getCameraIdList()) {
                Integer facing = cm.getCameraCharacteristics(c).get(CameraCharacteristics.LENS_FACING);
                if (id == null || (facing != null && facing == CameraCharacteristics.LENS_FACING_BACK)) {
                    id = c;
                }
            }
            if (id == null) {
                hint.setText(R.string.scan_no_camera);
                return;
            }
            StreamConfigurationMap map = cm.getCameraCharacteristics(id).get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP);
            Size size = pick(map.getOutputSizes(ImageFormat.YUV_420_888));
            view.getHolder().setFixedSize(size.getWidth(), size.getHeight());
            // Shown in the camera's proportions; what does not fit is cut off at the edges.
            View root = (View) view.getParent();
            int longer = Math.max(size.getWidth(), size.getHeight()), shorter = Math.min(size.getWidth(), size.getHeight());
            boolean portrait = root.getHeight() >= root.getWidth();
            view.setLayoutParams(new FrameLayout.LayoutParams(
                    portrait ? root.getWidth() : root.getHeight() * longer / shorter,
                    portrait ? root.getWidth() * longer / shorter : root.getHeight(), Gravity.CENTER));
            reader = ImageReader.newInstance(size.getWidth(), size.getHeight(), ImageFormat.YUV_420_888, 2);
            reader.setOnImageAvailableListener(this::frame, bg);
            cm.openCamera(id, new CameraDevice.StateCallback() {
                @Override
                public void onOpened(CameraDevice c) {
                    camera = c;
                    start();
                }

                @Override
                public void onDisconnected(CameraDevice c) {
                    c.close();
                    camera = null;
                }

                @Override
                public void onError(CameraDevice c, int error) {
                    c.close();
                    camera = null;
                }
            }, bg);
        } catch (CameraAccessException | SecurityException e) {
            hint.setText(getString(R.string.scan_no_camera) + " " + e.getMessage());
        }
    }

    /** Near 1280×960: enough for a QR code, little to decode, and 4:3 like the sensor, so that nothing is cut off. */
    private static Size pick(Size[] sizes) {
        Size best = sizes[0];
        for (Size s : sizes) {
            if (cost(s) < cost(best)) {
                best = s;
            }
        }
        return best;
    }

    private static long cost(Size s) {
        long pixels = Math.abs((long) s.getWidth() * s.getHeight() - 1280 * 960);
        return s.getWidth() * 3 == s.getHeight() * 4 ? pixels : pixels + 100_000_000;
    }

    private void start() {
        try {
            CaptureRequest.Builder b = camera.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW);
            b.addTarget(view.getHolder().getSurface());
            b.addTarget(reader.getSurface());
            b.set(CaptureRequest.CONTROL_AF_MODE, CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE);
            camera.createCaptureSession(Arrays.asList(view.getHolder().getSurface(), reader.getSurface()),
                    new CameraCaptureSession.StateCallback() {
                        @Override
                        public void onConfigured(CameraCaptureSession s) {
                            session = s;
                            try {
                                s.setRepeatingRequest(b.build(), null, bg);
                            } catch (CameraAccessException | IllegalStateException ignored) {
                            }
                        }

                        @Override
                        public void onConfigureFailed(CameraCaptureSession s) {
                        }
                    }, bg);
        } catch (CameraAccessException | IllegalStateException ignored) {
        }
    }

    /** Decodes a frame's luminance (the Y plane). */
    private void frame(ImageReader r) {
        Image img = r.acquireLatestImage();
        if (img == null) {
            return;
        }
        String text = null;
        try {
            if (done) {
                return;
            }
            Image.Plane y = img.getPlanes()[0];
            int w = img.getWidth(), h = img.getHeight(), stride = y.getRowStride();
            ByteBuffer buf = y.getBuffer();
            byte[] data = new byte[w * h];
            for (int row = 0; row < h; row++) {
                buf.position(row * stride);
                buf.get(data, row * w, w);
            }
            PlanarYUVLuminanceSource src = new PlanarYUVLuminanceSource(data, w, h, 0, 0, w, h, false);
            try {
                Result res = decoder.decodeWithState(new BinaryBitmap(new HybridBinarizer(src)));
                text = res.getText();
            } catch (Exception notFound) {
                decoder.reset();
            }
        } finally {
            img.close();
        }
        if (text == null) {
            return;
        }
        Uri u = Uri.parse(text.trim());
        if (!"ento".equalsIgnoreCase(u.getScheme())) {
            String t = text;
            runOnUiThread(() -> hint.setText(getString(R.string.scan_not_ento) + "\n" + t));
            return;
        }
        done = true;
        runOnUiThread(() -> {
            setResult(RESULT_OK, new Intent().setData(u));
            finish();
        });
    }

    private void close() {
        if (session != null) {
            session.close();
            session = null;
        }
        if (camera != null) {
            camera.close();
            camera = null;
        }
        if (reader != null) {
            reader.close();
            reader = null;
        }
    }
}
