package com.packetanalyzer.types;

import java.time.Instant;

/**
 * Per-flow connection entry, tracked by each FastPathProcessor.
 * Mirrors the C++ Connection struct.
 */
public class Connection {

    public FiveTuple tuple;
    public ConnectionState state = ConnectionState.NEW;
    public AppType appType = AppType.UNKNOWN;
    public String sni = ""; // Server Name Indication (if detected)
    public String ja3Hash = ""; // JA3 TLS fingerprint hash (MD5)
    public String ja3Client = ""; // Known client name from JA3 database (may be empty)

    public long packetsIn = 0;
    public long packetsOut = 0;
    public long bytesIn = 0;
    public long bytesOut = 0;

    public Instant firstSeen;
    public Instant lastSeen;

    public PacketAction action = PacketAction.FORWARD;

    // TCP state tracking
    public boolean synSeen = false;
    public boolean synAckSeen = false;
    public boolean finSeen = false;

    public Connection(FiveTuple tuple) {
        this.tuple = tuple;
        this.firstSeen = Instant.now();
        this.lastSeen = this.firstSeen;
    }
}
