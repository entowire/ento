package com.entowire.app;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.net.Uri;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.util.TypedValue;
import android.view.View;
import android.view.WindowManager;
import android.widget.AdapterView;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.ScrollView;
import android.widget.Spinner;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/** ento's one screen: join a network, turn it on and off, see its devices, choose an exit. */
public class MainActivity extends Activity {
    private static final int ASK_VPN = 1;
    private static final int SCAN = 2;

    private final Handler ui = new Handler(Looper.getMainLooper());
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private final Runnable refresh = this::refresh;

    private Settings settings;
    private TextView status, message;
    private Switch onoff;
    private View join, network;
    private EditText invite, deviceName, networkName;
    private Button joinButton;
    private Spinner exit;
    private LinearLayout devices;
    private boolean joining;
    private boolean resumed;
    private long connectingSince;
    /** The devices as last shown, to leave the screen alone while nothing changes. */
    private String shown = "";
    private final List<Integer> exits = new ArrayList<>();

    @Override
    protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        settings = new Settings(this);
        setContentView(R.layout.main);
        ((TextView) findViewById(R.id.title)).setText("ento " + BuildConfig.VERSION_NAME);
        status = findViewById(R.id.status);
        message = findViewById(R.id.message);
        onoff = findViewById(R.id.onoff);
        join = findViewById(R.id.join);
        network = findViewById(R.id.network);
        invite = findViewById(R.id.invite);
        deviceName = findViewById(R.id.device_name);
        networkName = findViewById(R.id.network_name);
        joinButton = findViewById(R.id.join_button);
        exit = findViewById(R.id.exit);
        devices = findViewById(R.id.devices);

        if (saved == null) {
            deviceName.setText(Settings.label(Build.MODEL));
        }
        findViewById(R.id.scan).setOnClickListener(v ->
                startActivityForResult(new Intent(this, ScanActivity.class), SCAN));
        joinButton.setOnClickListener(v -> join());
        onoff.setOnClickListener(v -> {
            if (onoff.isChecked()) {
                turnOn();
            } else {
                service(EntoVpnService.STOP);
            }
            refresh();
        });
        exit.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener() {
            @Override
            public void onItemSelected(AdapterView<?> a, View v, int i, long id) {
                if (i < exits.size() && exits.get(i) != settings.exit()) {
                    settings.setExit(exits.get(i), String.valueOf(a.getItemAtPosition(i)));
                    restart();
                }
            }

            @Override
            public void onNothingSelected(AdapterView<?> a) {
            }
        });
        findViewById(R.id.names).setOnClickListener(v -> askNetworkName());
        findViewById(R.id.log).setOnClickListener(v -> {
            String log = Native.log();
            showText(R.string.log, log.isEmpty() ? getString(R.string.log_empty) : log);
        });
        findViewById(R.id.licenses).setOnClickListener(v -> showLicenses());
        findViewById(R.id.leave).setOnClickListener(v -> new AlertDialog.Builder(this)
                .setTitle(R.string.leave_title)
                .setMessage(R.string.leave_text)
                .setPositiveButton(R.string.leave, (d, i) -> leave())
                .setNegativeButton(R.string.cancel, null)
                .show());
        if (saved == null) {
            readInvite(getIntent());
        }
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        readInvite(intent);
    }

    @Override
    protected void onResume() {
        super.onResume();
        resumed = true;
        refresh();
    }

    @Override
    protected void onPause() {
        super.onPause();
        resumed = false;
        ui.removeCallbacks(refresh);
    }

    @Override
    protected void onDestroy() {
        worker.shutdown();
        super.onDestroy();
    }

    @Override
    protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request == SCAN && result == RESULT_OK) {
            readInvite(data);
        } else if (request == ASK_VPN) {
            if (result == RESULT_OK) {
                service(null);
            } else {
                say(getString(R.string.vpn_refused));
            }
        }
    }

    /** Puts an invite from the scanner or another app into its field. */
    private void readInvite(Intent intent) {
        Uri u = intent == null ? null : intent.getData();
        if (u == null || !"ento".equalsIgnoreCase(u.getScheme())) {
            return;
        }
        if (settings.joined()) {
            say(getString(R.string.invite_while_joined));
        } else {
            invite.setText(u.toString());
            say(getString(R.string.invite_read));
        }
    }

    private void join() {
        String link = invite.getText().toString().trim();
        String device = Settings.label(deviceName.getText().toString());
        String name = Settings.label(networkName.getText().toString());
        if (link.isEmpty() || device.isEmpty()) {
            say(getString(link.isEmpty() ? R.string.invite_missing : R.string.name_missing));
            return;
        }
        joining = true;
        say(null);
        // The link is a secret until it is used, and the screen must not turn off and stop us.
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        refresh();
        new Thread(() -> {
            String error = Native.join(settings.dir.getPath(), device, link, new KeysOnly());
            if (error == null) {
                settings.setJoined(name);
            }
            ui.post(() -> {
                joining = false;
                getWindow().clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
                if (error == null) {
                    invite.setText("");
                    say(getString(R.string.joined));
                    if (!isDestroyed()) {
                        turnOn();
                    }
                } else {
                    say(error);
                }
                refresh();
            });
        }, "join").start();
    }

    /** Joining needs no tunnel, only the phone's key storage. */
    private static final class KeysOnly implements Host {
        @Override
        public int createTunnel(String request) throws Exception {
            throw new Exception("no tunnel while joining");
        }

        @Override
        public byte[] seal(byte[] secret) throws Exception {
            return Keystore.seal(secret);
        }

        @Override
        public byte[] unseal(byte[] sealed) throws Exception {
            return Keystore.unseal(sealed);
        }

        @Override
        public String dnsServers() {
            return "";
        }

        @Override
        public boolean externalPower() {
            return false;
        }
    }

    private void leave() {
        service(EntoVpnService.STOP);
        worker.execute(() -> {
            String error = null;
            try {
                while (EntoVpnService.state != EntoVpnService.State.OFF) {
                    Thread.sleep(100);
                }
                settings.leave();
            } catch (Exception e) {
                error = e.getMessage();
            }
            String e = error;
            ui.post(() -> {
                say(e);
                refresh();
            });
        });
    }

    private void askNetworkName() {
        EditText field = new EditText(this);
        field.setSingleLine();
        field.setHint(R.string.network_name);
        field.setText(settings.network());
        int p = dp(20);
        LinearLayout box = new LinearLayout(this);
        box.setPadding(p, 0, p, 0);
        box.addView(field, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));
        new AlertDialog.Builder(this)
                .setTitle(R.string.names)
                .setMessage(R.string.network_name_help)
                .setView(box)
                .setPositiveButton(R.string.save, (d, i) -> {
                    String name = Settings.label(field.getText().toString());
                    if (!name.equals(settings.network())) {
                        settings.setNetwork(name);
                        restart();
                    }
                })
                .setNegativeButton(R.string.cancel, null)
                .show();
    }

    /** Turns ento on, after Android asked the user about the VPN, which it does the first time. */
    private void turnOn() {
        say(null);
        Intent ask = VpnService.prepare(this);
        if (ask != null) {
            startActivityForResult(ask, ASK_VPN);
        } else {
            service(null);
        }
    }

    /** Applies a changed setting, if ento is on. */
    private void restart() {
        EntoVpnService.State s = EntoVpnService.state;
        if (s == EntoVpnService.State.ON || s == EntoVpnService.State.STARTING) {
            service(EntoVpnService.RESTART);
        }
        refresh();
    }

    private void service(String action) {
        startService(new Intent(this, EntoVpnService.class).setAction(action));
    }

    private void say(String text) {
        message.setText(text);
        message.setVisibility(text == null || text.isEmpty() ? View.GONE : View.VISIBLE);
    }

    /** Shows the state now, and again soon while the screen is on. */
    private void refresh() {
        ui.removeCallbacks(refresh);
        if (!resumed) {
            return;
        }
        worker.execute(() -> {
            String json = EntoVpnService.state == EntoVpnService.State.ON
                    ? Native.status(settings.dir.getPath()) : null;
            ui.post(() -> {
                try {
                    show(json == null ? null : new JSONObject(json));
                } catch (JSONException e) {
                    say(e.getMessage());
                }
                if (resumed) {
                    ui.removeCallbacks(refresh);
                    ui.postDelayed(refresh, json == null ? 500 : 2000);
                }
            });
        });
    }

    private void show(JSONObject s) throws JSONException {
        boolean joined = settings.joined();
        EntoVpnService.State state = EntoVpnService.state;
        boolean on = state == EntoVpnService.State.ON || state == EntoVpnService.State.STARTING;
        join.setVisibility(joined ? View.GONE : View.VISIBLE);
        network.setVisibility(joined ? View.VISIBLE : View.GONE);
        findViewById(R.id.names).setVisibility(joined ? View.VISIBLE : View.GONE);
        findViewById(R.id.leave).setVisibility(joined ? View.VISIBLE : View.GONE);
        joinButton.setEnabled(!joining);
        joinButton.setText(joining ? R.string.joining : R.string.join);
        onoff.setVisibility(joined ? View.VISIBLE : View.GONE);
        onoff.setEnabled(state != EntoVpnService.State.STOPPING);
        onoff.setChecked(on);

        int text = R.string.off;
        if (!joined) {
            text = R.string.not_joined;
        } else if (state == EntoVpnService.State.STOPPING) {
            text = R.string.stopping;
        } else if (state == EntoVpnService.State.STARTING) {
            text = R.string.starting;
        } else if (state == EntoVpnService.State.ON) {
            boolean connected = s != null && s.getBoolean("connected");
            if (connected || connectingSince == 0 || s != null && s.getBoolean("asleep")) {
                connectingSince = SystemClock.elapsedRealtime();
            }
            boolean longAgo = SystemClock.elapsedRealtime() - connectingSince > 15_000;
            text = s != null && s.getBoolean("asleep") ? R.string.asleep : !connected ? longAgo ? R.string.unreachable : R.string.connecting
                    : s.getBoolean("stale") ? R.string.stale : R.string.connected;
        } else {
            connectingSince = 0;
        }
        status.setText(text);
        if (EntoVpnService.error != null && !on) {
            say(EntoVpnService.error);
        }
        showDevices(s);
    }

    private void showDevices(JSONObject s) throws JSONException {
        String now = settings.exit() + settings.network() + (s == null ? "" : s.getJSONArray("devices").toString());
        if (now.equals(shown)) {
            return;
        }
        shown = now;
        exits.clear();
        devices.removeAllViews();
        List<String> names = new ArrayList<>();
        exits.add(0);
        names.add(getString(R.string.exit_none));
        JSONArray list = s == null ? new JSONArray() : s.getJSONArray("devices");
        findViewById(R.id.devices_title).setVisibility(list.length() == 0 ? View.GONE : View.VISIBLE);
        for (int i = 0; i < list.length(); i++) {
            JSONObject d = list.getJSONObject(i);
            int number = d.getInt("number");
            boolean self = number == s.getInt("device");
            boolean allowed = d.getBoolean("allowed");
            String name = d.getString("name");
            String how = getString(self ? R.string.this_device : !allowed ? R.string.not_allowed
                    : !d.isNull("direct") ? R.string.direct : d.getBoolean("idle") ? R.string.idle : R.string.relayed);
            addDevice(name, d.getString("ipv4"), how, self || allowed);
            JSONArray routes = d.getJSONArray("routes");
            for (int r = 0; r < routes.length(); r++) {
                if (!self && allowed && routes.getString(r).equals("0.0.0.0/0")) {
                    exits.add(number);
                    names.add(name);
                }
            }
        }
        if (!exits.contains(settings.exit())) {
            exits.add(settings.exit());
            names.add(s == null ? settings.exitName() : getString(R.string.exit_gone, settings.exitName()));
        }
        ArrayAdapter<String> a = new ArrayAdapter<>(this, android.R.layout.simple_spinner_item, names);
        a.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        exit.setAdapter(a);
        exit.setSelection(exits.indexOf(settings.exit()), false);
    }

    /** One device; a tap copies its address. */
    private void addDevice(String name, String address, String how, boolean usable) {
        TextView v = new TextView(this);
        v.setText(name + "\n" + address + " · " + how);
        v.setTextAppearance(android.R.style.TextAppearance_DeviceDefault_Medium);
        v.setAlpha(usable ? 1f : 0.5f);
        v.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
        v.setPadding(0, dp(8), 0, dp(8));
        v.setMinHeight(dp(48));
        TypedValue bg = new TypedValue();
        getTheme().resolveAttribute(android.R.attr.selectableItemBackground, bg, true);
        v.setBackgroundResource(bg.resourceId);
        v.setOnClickListener(x -> {
            getSystemService(ClipboardManager.class).setPrimaryClip(ClipData.newPlainText(name, address));
            if (Build.VERSION.SDK_INT < 33) { // later versions show it themselves
                Toast.makeText(this, getString(R.string.copied, address), Toast.LENGTH_SHORT).show();
            }
        });
        devices.addView(v);
    }

    private void showLicenses() {
        StringBuilder text = new StringBuilder();
        for (String file : new String[]{"LICENSE", "NOTICES"}) {
            try (InputStream in = getAssets().open(file)) {
                ByteArrayOutputStream out = new ByteArrayOutputStream();
                byte[] buf = new byte[8192];
                for (int n; (n = in.read(buf)) > 0; ) {
                    out.write(buf, 0, n);
                }
                text.append(out.toString("UTF-8")).append("\n\n");
            } catch (IOException e) {
                text.append(e.getMessage()).append('\n');
            }
        }
        // A list, because one view with all of this text would take seconds to open.
        ListView list = new ListView(this);
        list.setDivider(null);
        list.setAdapter(new ArrayAdapter<>(this, R.layout.paragraph, text.toString().split("\n{2,}")));
        new AlertDialog.Builder(this).setTitle(R.string.licenses).setView(list)
                .setPositiveButton(R.string.close, null).show();
    }

    private void showText(int title, String text) {
        TextView v = new TextView(this);
        v.setText(text);
        v.setTextIsSelectable(true);
        v.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        v.setPadding(dp(20), dp(8), dp(20), dp(8));
        ScrollView scroll = new ScrollView(this);
        scroll.addView(v);
        new AlertDialog.Builder(this).setTitle(title).setView(scroll)
                .setPositiveButton(R.string.close, null).show();
    }

    private int dp(int n) {
        return Math.round(n * getResources().getDisplayMetrics().density);
    }
}
