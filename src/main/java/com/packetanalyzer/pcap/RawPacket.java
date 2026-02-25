package com.packetanalyzer.pcap;

/**
 * A single raw captured packet.
 * Mirrors the C++ RawPacket struct.
 */
public class RawPacket {
    public PcapPacketHeader header = new PcapPacketHeader();
    public byte[] data; // Raw packet bytes
}
