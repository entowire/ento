package com.entowire.app;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.VpnService;
import android.os.BatteryManager;
import android.os.ParcelFileDescriptor;

import org.json.JSONArray;
import org.json.JSONObject;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Runs ento on a VPN that this service creates when ento asks for it. ento's own packets stay
 * outside of the VPN, because the app is excluded from it.
 */
public class EntoVpnService extends VpnService implements Host {
    static final String STOP = "com.entowire.app.STOP";
    static final String RESTART = "com.entowire.app.RESTART";

    enum State { OFF, STARTING, ON, STOPPING }

    static volatile State state = State.OFF;
    /** Why ento ended, or null. */
    static volatile String error;

    /** Starts and stops one after the other. */
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private Thread ento;

    private final ConnectivityManager.NetworkCallback changes = new ConnectivityManager.NetworkCallback() {
        @Override
        public void onAvailable(Network n) {
            Native.networkChanged();
        }

        @Override
        public void onLinkPropertiesChanged(Network n, LinkProperties lp) {
            Native.networkChanged();
        }
    };

    private final BroadcastReceiver power = new BroadcastReceiver() {
        @Override
        public void onReceive(Context context, Intent intent) {
            Native.networkChanged();
        }
    };

    @Override
    public void onCreate() {
        super.onCreate();
        registerReceiver(power, new IntentFilter(Intent.ACTION_POWER_CONNECTED));
        getSystemService(ConnectivityManager.class).registerDefaultNetworkCallback(changes);
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent == null ? null : intent.getAction();
        if (STOP.equals(action)) {
            state = State.STOPPING;
            worker.execute(() -> {
                stopEnto();
                stopSelf();
            });
            return START_NOT_STICKY;
        }
        worker.execute(() -> {
            if (RESTART.equals(action)) {
                stopEnto();
            }
            startEnto();
        });
        return START_STICKY;
    }

    /** The user turned the VPN off in Android's settings, or another VPN app took over. */
    @Override
    public void onRevoke() {
        state = State.STOPPING;
        worker.execute(() -> {
            stopEnto();
            stopSelf();
        });
    }

    @Override
    public void onDestroy() {
        unregisterReceiver(power);
        getSystemService(ConnectivityManager.class).unregisterNetworkCallback(changes);
        worker.execute(this::stopEnto);
        worker.shutdown();
        super.onDestroy();
    }

    private void startEnto() {
        if (ento != null && ento.isAlive()) {
            return;
        }
        Settings s = new Settings(this);
        if (!s.joined()) {
            state = State.OFF;
            stopSelf();
            return;
        }
        error = null;
        state = State.STARTING;
        ento = new Thread(() -> {
            String e;
            try {
                e = Native.run(s.dir.getPath(), s.exit(), s.network(), this);
            } catch (RuntimeException x) {
                e = x.getMessage();
            }
            error = e;
            state = State.OFF;
            if (e != null) {
                stopSelf();
            }
        }, "ento");
        ento.start();
    }

    private void stopEnto() {
        try {
            while (ento != null && ento.isAlive()) {
                Native.stop(); // again, in case it was only starting
                ento.join(300);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        state = State.OFF;
    }

    @Override
    public int createTunnel(String request) throws Exception {
        JSONObject r = new JSONObject(request);
        Builder b = new Builder()
                .setSession("ento")
                .setMtu(r.getInt("mtu"))
                .setMetered(false) // as metered as the network below
                .addDisallowedApplication(getPackageName());
        JSONArray addresses = r.getJSONArray("addresses");
        for (int i = 0; i < addresses.length(); i++) {
            String[] a = addresses.getString(i).split("/");
            int length = Integer.parseInt(a[1]);
            b.addAddress(a[0], length);
            b.addRoute(network(InetAddress.getByName(a[0]), length), length);
        }
        JSONArray routes = r.getJSONArray("routes");
        for (int i = 0; i < routes.length(); i++) {
            String[] a = routes.getString(i).split("/");
            b.addRoute(a[0], Integer.parseInt(a[1]));
        }
        if (!r.isNull("dns")) {
            b.addDnsServer(r.getString("dns"));
        }
        ParcelFileDescriptor fd = b.establish();
        if (fd == null) {
            throw new Exception("Android does not allow the VPN: turn ento on in the app, or turn off the other VPN that is always on");
        }
        state = State.ON;
        return fd.detachFd();
    }

    /** The network that an address with this prefix length is in. */
    private static InetAddress network(InetAddress address, int length) throws Exception {
        byte[] b = address.getAddress();
        for (int i = length; i < b.length * 8; i++) {
            b[i / 8] &= (byte) ~(0x80 >> i % 8);
        }
        return InetAddress.getByAddress(b);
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
    public boolean externalPower() {
        Intent battery = registerReceiver(null, new IntentFilter(Intent.ACTION_BATTERY_CHANGED));
        return battery != null && battery.getIntExtra(BatteryManager.EXTRA_PLUGGED, 0) != 0;
    }

    /** For this app, which is not in the VPN, the active network is the one below it. */
    @Override
    public String dnsServers() {
        ConnectivityManager cm = getSystemService(ConnectivityManager.class);
        Network n = cm.getActiveNetwork();
        LinkProperties lp = n == null ? null : cm.getLinkProperties(n);
        StringBuilder out = new StringBuilder();
        if (lp != null) {
            for (InetAddress a : lp.getDnsServers()) {
                String s = a.getHostAddress();
                if (a instanceof Inet6Address) {
                    int zone = ((Inet6Address) a).getScopeId();
                    s = "[" + s.replaceAll("%.*", "") + (zone == 0 ? "" : "%" + zone) + "]";
                }
                out.append(s).append(":53 ");
            }
        }
        return out.toString();
    }
}
