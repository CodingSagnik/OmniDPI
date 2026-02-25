package com.packetanalyzer.parser;

/**
 * Parsed, human-readable representation of a single packet.
 * Mirrors the C++ ParsedPacket struct.
 */
public class ParsedPacket {

    // Timestamps from PCAP header
    public long timestampSec;
    public long timestampUsec;

    // Ethernet layer
    public String srcMac;
    public String destMac;
    public int etherType; // 0x0800 = IPv4, 0x86DD = IPv6, 0x0806 = ARP

    // IP layer
    public boolean hasIp = false;
    public boolean isIpv6 = false; // true for IPv6 (EtherType 0x86DD)
    public int ipVersion;
    public String srcIp;
    public String destIp;
    public int protocol; // 6=TCP, 17=UDP, 1=ICMP
    public int ttl;

    // Transport layer
    public boolean hasTcp = false;
    public boolean hasUdp = false;
    public int srcPort;
    public int destPort;

    // TCP-specific
    public byte tcpFlags;
    public long seqNumber;
    public long ackNumber;

    // Payload
    public int payloadLength = 0;
    public int payloadOffset = 0; // offset into the raw packet byte array
}
