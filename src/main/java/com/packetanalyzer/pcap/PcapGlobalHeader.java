package com.packetanalyzer.pcap;

/**
 * PCAP global file header (24 bytes).
 * Mirrors the C++ PcapGlobalHeader struct.
 */
public class PcapGlobalHeader {
    public long magicNumber; // 0xa1b2c3d4 (or swapped)
    public int versionMajor; // Usually 2
    public int versionMinor; // Usually 4
    public int thisZone; // GMT offset (usually 0)
    public long sigFigs; // Accuracy of timestamps
    public long snapLen; // Max captured packet length
    public long network; // Data link type (1 = Ethernet)
}
