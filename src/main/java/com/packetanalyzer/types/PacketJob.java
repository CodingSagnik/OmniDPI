package com.packetanalyzer.types;

/**
 * Self-contained packet job passed between pipeline threads.
 * Mirrors the C++ PacketJob struct.
 *
 * All data is copied in; no raw pointers. 'payloadData' is a slice view
 * of 'data' (same backing array, just different offset/length).
 */
public class PacketJob {

    public int packetId;
    public FiveTuple tuple;
    public byte[] data; // Raw packet bytes (full frame)

    // Pre-computed byte offsets within 'data'
    public int ethOffset = 0;
    public int ipOffset = 0;
    public int transportOffset = 0;
    public int payloadOffset = 0;
    public int payloadLength = 0;

    public byte tcpFlags = 0;

    // Timestamps (from PCAP header)
    public long tsSec;
    public long tsUsec;

    // Convenience: payload slice (points into 'data' at payloadOffset)
    public byte[] payloadData() {
        if (payloadLength <= 0 || payloadOffset >= data.length)
            return new byte[0];
        int len = Math.min(payloadLength, data.length - payloadOffset);
        byte[] slice = new byte[len];
        System.arraycopy(data, payloadOffset, slice, 0, len);
        return slice;
    }
}
