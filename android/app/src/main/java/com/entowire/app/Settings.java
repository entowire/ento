package com.entowire.app;

import android.content.Context;
import android.content.SharedPreferences;

import java.io.File;

/** The network's folder, and what the user chose. */
final class Settings {
    private final SharedPreferences prefs;
    final File dir;

    Settings(Context c) {
        prefs = c.getSharedPreferences("ento", Context.MODE_PRIVATE);
        dir = new File(c.getFilesDir(), "network");
    }

    boolean joined() {
        return prefs.getBoolean("joined", false);
    }

    void setJoined(String network) {
        prefs.edit().putBoolean("joined", true).putString("network", network).apply();
    }

    /** The user's name for the network, for DNS names; empty without. */
    String network() {
        return prefs.getString("network", "");
    }

    void setNetwork(String name) {
        prefs.edit().putString("network", name).apply();
    }

    /** The number of the device whose internet connection we use, or 0. */
    int exit() {
        return prefs.getInt("exit", 0);
    }

    /** Its name when it was chosen. */
    String exitName() {
        return prefs.getString("exitName", "");
    }

    void setExit(int device, String name) {
        prefs.edit().putInt("exit", device).putString("exitName", name).apply();
    }

    /** Forgets the network and its keys. ento must not be running. */
    void leave() throws Exception {
        Keystore.forget();
        File[] files = dir.listFiles();
        if (files != null) {
            for (File f : files) {
                f.delete();
            }
        }
        prefs.edit().clear().apply();
    }

    /** What ento accepts as a name: lowercase letters, digits and hyphens. */
    static String label(String s) {
        String l = s.trim().toLowerCase(java.util.Locale.ROOT).replaceAll("[^a-z0-9]+", "-").replaceAll("^-+|-+$", "");
        return l.length() > 63 ? l.substring(0, 63).replaceAll("-+$", "") : l;
    }
}
