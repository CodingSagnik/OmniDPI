package com.packetanalyzer.types;

import java.util.Objects;

/**
 * Five-tuple that uniquely identifies a network flow.
 * Mirrors the C++ FiveTuple struct including its hash and equality logic.
 *
 * IP addresses and ports are stored in the same representation the parser
 * extracts them (IPs as int, ports as int using unsigned semantics).
 */
public final class FiveTuple {

    public final int srcIp; // 32-bit IP (network byte order stored as Java int)
    public final int dstIp;
    public final int srcPort; // 0–65535 stored in int (Java has no unsigned short)
    public final int dstPort;
    public final byte protocol; // 6 = TCP, 17 = UDP

    public FiveTuple(int srcIp, int dstIp, int srcPort, int dstPort, byte protocol) {
        this.srcIp = srcIp;
        this.dstIp = dstIp;
        this.srcPort = srcPort;
        this.dstPort = dstPort;
        this.protocol = protocol;
    }

    /** Returns the reverse tuple (swap src↔dst) for bidirectional flow matching. */
    public FiveTuple reverse() {
        return new FiveTuple(dstIp, srcIp, dstPort, srcPort, protocol);
    }

    @Override
    public boolean equals(Object o) {
        if (this == o)
            return true;
        if (!(o instanceof FiveTuple t))
            return false;
        return srcIp == t.srcIp && dstIp == t.dstIp &&
                srcPort == t.srcPort && dstPort == t.dstPort &&
                protocol == t.protocol;
    }

    /**
     * Hash combining all five fields using the same golden-ratio constant
     * (0x9e3779b9) as the C++ FiveTupleHash, so hashing behaviour is identical.
     */
    @Override
    public int hashCode() {
        long h = 0;
        h ^= Integer.toUnsignedLong(srcIp) + 0x9e3779b9L + (h << 6) + (h >> 2);
        h ^= Integer.toUnsignedLong(dstIp) + 0x9e3779b9L + (h << 6) + (h >> 2);
        h ^= Integer.toUnsignedLong(srcPort) + 0x9e3779b9L + (h << 6) + (h >> 2);
        h ^= Integer.toUnsignedLong(dstPort) + 0x9e3779b9L + (h << 6) + (h >> 2);
        h ^= Byte.toUnsignedLong(protocol) + 0x9e3779b9L + (h << 6) + (h >> 2);
        return (int) h;
    }

    /** Format IP integer (little-endian byte layout from the parser) as x.x.x.x */
    private static String formatIp(int ip) {
        return ((ip) & 0xFF) + "." +
                ((ip >> 8) & 0xFF) + "." +
                ((ip >> 16) & 0xFF) + "." +
                ((ip >> 24) & 0xFF);
    }

    @Override
    public String toString() {
        String proto = (protocol == 6) ? "TCP" : (protocol == 17) ? "UDP" : "?";
        return formatIp(srcIp) + ":" + (srcPort & 0xFFFF) +
                " -> " +
                formatIp(dstIp) + ":" + (dstPort & 0xFFFF) +
                " (" + proto + ")";
    }
}
