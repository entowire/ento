package com.entowire.app;

/** The native library, android/native. */
final class Native {
    static {
        System.loadLibrary("ento_android");
    }

    private Native() {
    }

    /** Joins with an invite, which takes up to 90 seconds. Returns the error, or null. */
    static native String join(String dir, String name, String invite, Host host);

    /** Runs ento until stop(). exit is a device number, or 0. Returns the error, or null. */
    static native String run(String dir, int exit, String network, Host host);

    static native void stop();

    /** The phone moved to another network, got another address, or was put on external power. */
    static native void networkChanged();

    /** The status as JSON, or null when ento does not run. */
    static native String status(String dir);

    /** The last lines of what ento reported. */
    static native String log();
}
