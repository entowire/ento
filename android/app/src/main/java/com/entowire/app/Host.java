package com.entowire.app;

/** What the native library asks of the app. It calls these methods on its own threads. */
interface Host {
    /** Creates the VPN that the JSON request describes and returns its file descriptor, detached. */
    int createTunnel(String request) throws Exception;

    byte[] seal(byte[] secret) throws Exception;

    byte[] unseal(byte[] sealed) throws Exception;

    /** The DNS servers of the network in use, as "address:port", separated by spaces. */
    String dnsServers();

    /** Whether the phone is on external power: ento then stays connected while nothing uses it. */
    boolean externalPower();
}
