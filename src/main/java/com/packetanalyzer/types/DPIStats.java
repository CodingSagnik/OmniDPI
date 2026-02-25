package com.packetanalyzer.types;

import java.util.concurrent.atomic.AtomicLong;

/**
 * Global atomic statistics counters.
 * Mirrors the C++ DPIStats struct with std::atomic<uint64_t> fields.
 */
public class DPIStats {

    public final AtomicLong totalPackets = new AtomicLong(0);
    public final AtomicLong totalBytes = new AtomicLong(0);
    public final AtomicLong forwardedPackets = new AtomicLong(0);
    public final AtomicLong droppedPackets = new AtomicLong(0);
    public final AtomicLong tcpPackets = new AtomicLong(0);
    public final AtomicLong udpPackets = new AtomicLong(0);
    public final AtomicLong ipv6Packets = new AtomicLong(0); // Feature 6: IPv6 support
    public final AtomicLong otherPackets = new AtomicLong(0);
    public final AtomicLong activeConnections = new AtomicLong(0);
}
