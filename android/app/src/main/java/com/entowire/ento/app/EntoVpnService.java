package com.entowire.ento.app;

import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;

import com.entowire.ento.mobile.Mobile;
import com.entowire.ento.mobile.SocketProtector;

import org.json.JSONObject;

/**
 * Creates the VPN interface with the device's overlay address and the network's route, and hands
 * its file descriptor to the agent. Only the overlay network (and offices behind gateways) goes
 * through it, unless the phone uses an exit: then everything does (0.0.0.0/0), and IPv6, which the
 * VPN has none of, stays blocked. Its DNS server is the agent's resolver once the agent has one
 * that answers every name (the network's own names, the rest through the exit or the DNS servers of
 * the phone's other network, which the service gives it). WireGuard's own sockets are protected
 * (protect(int), called by the agent) so they never enter the tunnel, even towards endpoints inside
 * the overlay range.
 *
 * A phone in several networks (0.60) has one VPN for all: every network's address and range, every
 * network's routes; the agent sends each packet to its network. Joining or leaving one creates the
 * VPN again with the networks then.
 *
 * Starting, stopping and creating the VPN again run one at a time (lock) and never on the main
 * thread: stopping waits for the agent, which takes a moment, and Android ends an app whose main
 * thread waits (a Disconnect seemed to crash it). Once stop is asked (wanted false) nothing creates
 * the VPN again until a start is asked.
 */
public class EntoVpnService extends VpnService implements SocketProtector {
    static final String START = "com.entowire.ento.START";
    static final String STOP = "com.entowire.ento.STOP";

    // Whether the person wants the VPN (Connect, until Disconnect, a revoke or the service's end).
    private volatile boolean wanted;
    // Held while the VPN is created, created again or stopped.
    private final Object lock = new Object();
    // The routes' networks (offices behind gateways) the VPN was created with: Android fixes a VPN's
    // routes when it is created, so it is created again when the agent wants others.
    private volatile java.util.List<String> routes = new java.util.ArrayList<>();
    // The VPN's DNS server, the agent's resolver ("" for none).
    private volatile String dns = "";
    private volatile boolean watching;
    private volatile boolean polling;
    // The networks' addresses the VPN was created with ("address/bits" each, the first first).
    private volatile java.util.List<String> addresses = new java.util.ArrayList<>();
    // Whether routes and dns were taken from the last session of this enrollment (remembered): the
    // VPN is created with them at once, instead of without them and again seconds later, when the
    // network map names them (the person saw it connect, disconnect and connect).
    private volatile boolean loaded;

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent == null ? START : intent.getAction();
        Logs.i("VPN service: " + (intent == null ? "restarted by Android" : STOP.equals(action) ? "stop asked" : "start asked"));
        if (STOP.equals(action)) {
            wanted = false;
            new Thread(() -> {
                synchronized (lock) {
                    Mobile.stop();
                }
                stopSelfResult(startId); // unless Connect was tapped again meanwhile
            }, "stop").start();
            return START_NOT_STICKY;
        }
        wanted = true;
        new Thread(() -> {
            synchronized (lock) {
                if (wanted && !agentRunning()) start();
            }
        }, "start").start();
        return START_STICKY;
    }

    private boolean agentRunning() {
        try {
            return new JSONObject(Mobile.status(Agent.stateDir(this), "")).optBoolean("running");
        } catch (Exception e) {
            return false;
        }
    }

    /** Creates the VPN and starts the agent on it; the caller holds lock. */
    private void start() {
        if (!wanted) return;
        try {
            String dir = Agent.stateDir(this);
            String net = Mobile.network(dir);
            if (net.isEmpty()) {
                Logs.w("not enrolled", null);
                stopSelf();
                return;
            }
            JSONObject n = new JSONObject(net);
            if (!loaded) {
                loaded = true;
                remembered(n.getString("address"));
            }
            Builder b = new Builder()
                    .setSession("ento")
                    .setMtu(n.getInt("mtu"));
            addresses = addressesOf(n);
            org.json.JSONArray nets = n.optJSONArray("networks");
            if (nets == null) { // an agent older than 0.60
                nets = new org.json.JSONArray().put(n);
            }
            for (int i = 0; i < nets.length(); i++) {
                JSONObject x = nets.getJSONObject(i);
                String[] network = x.getString("network").split("/");
                b.addAddress(x.getString("address"), x.getInt("prefix_bits"))
                        .addRoute(network[0], Integer.parseInt(network[1]));
            }
            for (String r : routes) {
                String[] p = r.split("/");
                b.addRoute(p[0], Integer.parseInt(p[1]));
            }
            if (!dns.isEmpty()) b.addDnsServer(dns);
            ParcelFileDescriptor pfd = b.establish();
            if (pfd == null) {
                Logs.w("VPN permission not granted", null);
                stopSelf();
                return;
            }
            try {
                // The system routes the app's own sockets into the VPN only once the VPN network is
                // up; sockets opened before would reach the control nodes outside the tunnel.
                awaitVpnNetwork(n.getString("address"));
            } catch (Exception e) {
                pfd.close();
                throw e;
            }
            if (!wanted) { // Disconnect while it was being created
                pfd.close();
                return;
            }
            Agent.reportPosture(this);
            giveUpstreamDns();
            Mobile.start(dir, pfd.detachFd(), Agent.hostname(this), this); // the agent owns the interface now, even refused
            Logs.i("VPN up: " + addresses + ", routes " + routes + (dns.isEmpty() ? "" : ", DNS " + dns));
            if (!polling) { // sign-in approvals for this phone's person, while the tunnel is up
                polling = true;
                new Thread(() -> {
                    Approvals.poll(this, dir, () -> wanted);
                    polling = false;
                }, "approvals").start();
            }
            if (!watching) {
                watching = true;
                new Thread(() -> watchRoutes(dir), "routes").start();
            }
        } catch (Exception e) {
            Logs.w("start", e);
            Mobile.stop();
            stopSelf();
        }
    }

    /** Creates the VPN again when the routes (or the exit) the agent wants change (checked every 3 s). */
    private void watchRoutes(String dir) {
        while (wanted) {
            try {
                Thread.sleep(3000);
                giveUpstreamDns(); // the phone may have changed networks
                JSONObject s = new JSONObject(Mobile.status(dir, ""));
                org.json.JSONArray a = s.optJSONArray("routes");
                java.util.List<String> want = new java.util.ArrayList<>();
                if (a != null) for (int i = 0; i < a.length(); i++) want.add(a.getString(i));
                String server = s.optString("dns");
                // A network joined or left: its address comes or goes with the VPN created again.
                String net = Mobile.network(dir);
                java.util.List<String> have = net.isEmpty() ? addresses : addressesOf(new JSONObject(net));
                if (s.optBoolean("running") && !have.equals(addresses)) {
                    Logs.i("networks now " + have + ": creating the VPN again");
                    again();
                    continue;
                }
                // Only once the network map arrived (a restarted agent knows no routes before it).
                if (!s.optBoolean("running") || !s.has("approved") || (want.equals(routes) && server.equals(dns))) continue;
                Logs.i("routes now " + want + (server.isEmpty() ? "" : ", DNS " + server) + ": creating the VPN again");
                routes = want;
                dns = server;
                remember(s.optString("address"));
                again();
            } catch (InterruptedException e) {
                return;
            } catch (Exception e) {
                Logs.w("routes", e);
            }
        }
        watching = false;
    }

    /** Creates the VPN again, unless stop was asked meanwhile. */
    private void again() {
        synchronized (lock) {
            if (!wanted) return;
            Mobile.stop();
            start();
        }
    }

    /** The networks' addresses Mobile.network names, "address/bits" each, the first first. */
    private static java.util.List<String> addressesOf(JSONObject n) throws org.json.JSONException {
        java.util.List<String> out = new java.util.ArrayList<>();
        org.json.JSONArray nets = n.optJSONArray("networks");
        if (nets == null) {
            out.add(n.getString("address") + "/" + n.getInt("prefix_bits"));
            return out;
        }
        for (int i = 0; i < nets.length(); i++) {
            JSONObject x = nets.getJSONObject(i);
            out.add(x.getString("address") + "/" + x.getInt("prefix_bits"));
        }
        return out;
    }

    /**
     * Loads the routes and DNS server the VPN last had for this enrollment (its address), but for
     * an exit's 0.0.0.0/0: until the agent has a map it has no exit, and the VPN would swallow all
     * the phone's traffic (control nodes that do not answer kept a phone without internet). The
     * exit's route comes with the map, and the VPN is created again with it.
     */
    private void remembered(String address) {
        android.content.SharedPreferences p = getSharedPreferences("vpn", MODE_PRIVATE);
        if (!address.equals(p.getString("address", ""))) return;
        java.util.List<String> saved = new java.util.ArrayList<>();
        for (String r : p.getString("routes", "").split(",")) {
            if (r.matches("[0-9.]+/[0-9]+") && !r.endsWith("/0")) saved.add(r);
        }
        String server = p.getString("dns", "");
        routes = saved;
        dns = server.matches("[0-9.]+") ? server : "";
        if (!routes.isEmpty() || !dns.isEmpty()) Logs.i("VPN created with the last session's routes " + routes + (dns.isEmpty() ? "" : ", DNS " + dns));
    }

    /** Keeps the routes and DNS server the agent wants, for the next start. */
    private void remember(String address) {
        if (address.isEmpty()) return;
        getSharedPreferences("vpn", MODE_PRIVATE).edit().putString("address", address)
                .putString("routes", String.join(",", routes)).putString("dns", dns).apply();
    }

    /**
     * Gives the agent the DNS servers of the network the phone uses beside the VPN (a validated
     * one first): its resolver asks them for names that are neither the network's nor an exit's.
     */
    private void giveUpstreamDns() {
        ConnectivityManager cm = getSystemService(ConnectivityManager.class);
        String best = "", any = "";
        for (Network net : cm.getAllNetworks()) {
            NetworkCapabilities caps = cm.getNetworkCapabilities(net);
            LinkProperties props = cm.getLinkProperties(net);
            if (caps == null || props == null || caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                    || !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue;
            StringBuilder sb = new StringBuilder(); // IPv4 and IPv6 (a mobile network may have only IPv6 servers)
            for (java.net.InetAddress a : props.getDnsServers()) {
                sb.append(sb.length() > 0 ? "," : "").append(a.getHostAddress());
            }
            if (sb.length() == 0) continue;
            if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) && best.isEmpty()) best = sb.toString();
            if (any.isEmpty()) any = sb.toString();
        }
        Mobile.setUpstreamDNS(best.isEmpty() ? any : best);
    }

    /** Waits (at most 5 s) until the system lists a VPN network carrying the device's address. */
    private void awaitVpnNetwork(String address) throws InterruptedException {
        ConnectivityManager cm = getSystemService(ConnectivityManager.class);
        for (int i = 0; i < 50; i++) {
            for (Network net : cm.getAllNetworks()) {
                NetworkCapabilities caps = cm.getNetworkCapabilities(net);
                LinkProperties props = cm.getLinkProperties(net);
                if (caps == null || props == null || !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue;
                for (LinkAddress a : props.getLinkAddresses()) {
                    if (a.getAddress().getHostAddress().equals(address)) return;
                }
            }
            Thread.sleep(100);
        }
        Logs.w("VPN network not reported after 5 s; starting anyway", null);
    }

    @Override
    public void onRevoke() {
        Logs.i("VPN revoked (another VPN app, or the person in Android's settings)");
        stopAgent();
        super.onRevoke();
    }

    @Override
    public void onDestroy() {
        Logs.i("VPN service destroyed");
        stopAgent();
        super.onDestroy();
    }

    /** Stops the agent off the main thread (it waits for the agent to end). */
    private void stopAgent() {
        wanted = false;
        new Thread(() -> {
            synchronized (lock) {
                Mobile.stop();
            }
        }, "stop").start();
    }
}
