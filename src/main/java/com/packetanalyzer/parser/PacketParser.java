package com.packetanalyzer.parser;

import com.packetanalyzer.pcap.RawPacket;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * Parses raw PCAP packet bytes layer-by-layer into a ParsedPacket.
 * Mirrors the C++ PacketParser class exactly.
 *
 * All header fields are read in BIG_ENDIAN (network byte order).
 * The C++ code used portable ntohs/ntohl — java ByteBuffer with BIG_ENDIAN is
 * equivalent.
 */
public class PacketParser {

    // EtherType constants
    public static final int ETHERTYPE_IPV4 = 0x0800;
    public static final int ETHERTYPE_IPV6 = 0x86DD;
    public static final int ETHERTYPE_ARP = 0x0806;

    // Protocol numbers
    public static final int PROTO_ICMP = 1;
    public static final int PROTO_TCP = 6;
    public static final int PROTO_UDP = 17;

    // TCP flag bits
    public static final int TCP_FIN = 0x01;
    public static final int TCP_SYN = 0x02;
    public static final int TCP_RST = 0x04;
    public static final int TCP_PSH = 0x08;
    public static final int TCP_ACK = 0x10;
    public static final int TCP_URG = 0x20;

    /**
     * Parse a raw packet. Returns false if the packet is too short or malformed.
     */
    public static boolean parse(RawPacket raw, ParsedPacket out) {
        out.timestampSec = raw.header.tsSec;
        out.timestampUsec = raw.header.tsUsec;

        byte[] data = raw.data;
        int len = data.length;
        int offset = 0;

        // ---- Ethernet (14 bytes) ----
        if (len < 14)
            return false;

        out.destMac = macToString(data, 0);
        out.srcMac = macToString(data, 6);
        out.etherType = ((data[12] & 0xFF) << 8) | (data[13] & 0xFF);
        offset = 14;

        // ---- IPv4 ----
        if (out.etherType == ETHERTYPE_IPV4) {
            if (len < offset + 20)
                return false;

            int versionIhl = data[offset] & 0xFF;
            out.ipVersion = (versionIhl >> 4) & 0x0F;
            int ihl = versionIhl & 0x0F;

            if (out.ipVersion != 4)
                return false; // Only IPv4 supported

            int ipHeaderLen = ihl * 4;
            if (ipHeaderLen < 20 || len < offset + ipHeaderLen)
                return false;

            out.ttl = data[offset + 8] & 0xFF;
            out.protocol = data[offset + 9] & 0xFF;
            out.srcIp = ipToString(data, offset + 12);
            out.destIp = ipToString(data, offset + 16);
            out.hasIp = true;
            offset += ipHeaderLen;

            // ---- TCP ----
            if (out.protocol == PROTO_TCP) {
                if (len < offset + 20)
                    return false;
                out.srcPort = readUint16BE(data, offset);
                out.destPort = readUint16BE(data, offset + 2);
                out.seqNumber = readUint32BE(data, offset + 4);
                out.ackNumber = readUint32BE(data, offset + 8);
                int dataOffset = (data[offset + 12] >> 4) & 0x0F;
                int tcpHdrLen = dataOffset * 4;
                out.tcpFlags = data[offset + 13];
                if (tcpHdrLen < 20 || len < offset + tcpHdrLen)
                    return false;
                out.hasTcp = true;
                offset += tcpHdrLen;

                // ---- UDP ----
            } else if (out.protocol == PROTO_UDP) {
                if (len < offset + 8)
                    return false;
                out.srcPort = readUint16BE(data, offset);
                out.destPort = readUint16BE(data, offset + 2);
                out.hasUdp = true;
                offset += 8;
            }
            // ---- IPv6 (EtherType 0x86DD) ----
        } else if (out.etherType == ETHERTYPE_IPV6) {
            // IPv6 fixed header is always 40 bytes:
            // version(4b)+traffic-class(8b)+flow-label(20b) = 4 bytes
            // payload-length(2) + next-header(1) + hop-limit(1) = 4 bytes
            // src-addr(16) + dst-addr(16) = 32 bytes
            if (len < offset + 40)
                return false;

            out.ipVersion = 6;
            out.isIpv6 = true;

            // Next header maps the same as IPv4 protocol for TCP/UDP
            out.protocol = data[offset + 6] & 0xFF;
            out.ttl = data[offset + 7] & 0xFF; // hop limit
            out.srcIp = ipv6ToString(data, offset + 8);
            out.destIp = ipv6ToString(data, offset + 24);
            out.hasIp = true;
            offset += 40;

            // ---- TCP over IPv6 ----
            if (out.protocol == PROTO_TCP) {
                if (len < offset + 20)
                    return false;
                out.srcPort = readUint16BE(data, offset);
                out.destPort = readUint16BE(data, offset + 2);
                out.seqNumber = readUint32BE(data, offset + 4);
                out.ackNumber = readUint32BE(data, offset + 8);
                int dataOffset = (data[offset + 12] >> 4) & 0x0F;
                int tcpHdrLen = dataOffset * 4;
                out.tcpFlags = data[offset + 13];
                if (tcpHdrLen < 20 || len < offset + tcpHdrLen)
                    return false;
                out.hasTcp = true;
                offset += tcpHdrLen;

                // ---- UDP over IPv6 ----
            } else if (out.protocol == PROTO_UDP) {
                if (len < offset + 8)
                    return false;
                out.srcPort = readUint16BE(data, offset);
                out.destPort = readUint16BE(data, offset + 2);
                out.hasUdp = true;
                offset += 8;
            }
        }

        // Payload
        out.payloadOffset = offset;
        out.payloadLength = Math.max(0, len - offset);
        return true;
    }

    // ---- Helpers ----

    public static String macToString(byte[] data, int offset) {
        StringBuilder sb = new StringBuilder(17);
        for (int i = 0; i < 6; i++) {
            if (i > 0)
                sb.append(':');
            sb.append(String.format("%02x", data[offset + i] & 0xFF));
        }
        return sb.toString();
    }

    /** IP stored in network byte order (big-endian) as 4 consecutive bytes. */
    public static String ipToString(byte[] data, int offset) {
        return (data[offset] & 0xFF) + "." +
                (data[offset + 1] & 0xFF) + "." +
                (data[offset + 2] & 0xFF) + "." +
                (data[offset + 3] & 0xFF);
    }

    /**
     * Parse an IPv4 dotted-decimal string to a 32-bit int stored in
     * the same byte layout the parser produces from raw bytes:
     * octet[0] in bits 0-7, octet[1] in bits 8-15, etc. (little-endian octets).
     */
    public static int parseIpToInt(String ipStr) {
        String[] parts = ipStr.split("\\.");
        if (parts.length != 4)
            return 0;
        int result = 0;
        for (int i = 0; i < 4; i++) {
            int octet = Integer.parseInt(parts[i].trim());
            result |= (octet << (i * 8));
        }
        return result;
    }

    public static String protocolToString(int protocol) {
        return switch (protocol) {
            case PROTO_ICMP -> "ICMP";
            case PROTO_TCP -> "TCP";
            case PROTO_UDP -> "UDP";
            default -> "Unknown(" + protocol + ")";
        };
    }

    public static String tcpFlagsToString(byte flags) {
        StringBuilder sb = new StringBuilder();
        if ((flags & TCP_SYN) != 0)
            sb.append("SYN ");
        if ((flags & TCP_ACK) != 0)
            sb.append("ACK ");
        if ((flags & TCP_FIN) != 0)
            sb.append("FIN ");
        if ((flags & TCP_RST) != 0)
            sb.append("RST ");
        if ((flags & TCP_PSH) != 0)
            sb.append("PSH ");
        if ((flags & TCP_URG) != 0)
            sb.append("URG ");
        return sb.length() == 0 ? "none" : sb.toString().trim();
    }

    static int readUint16BE(byte[] data, int offset) {
        return ((data[offset] & 0xFF) << 8) | (data[offset + 1] & 0xFF);
    }

    static long readUint32BE(byte[] data, int offset) {
        return ((data[offset] & 0xFFL) << 24) |
                ((data[offset + 1] & 0xFFL) << 16) |
                ((data[offset + 2] & 0xFFL) << 8) |
                ((data[offset + 3] & 0xFFL));
    }

    /**
     * Convert a 16-byte IPv6 address (big-endian, as found in the packet)
     * to standard colon-separated hexadecimal notation.
     * e.g. 2001:0db8:0000:0000:0000:0000:0000:0001
     */
    public static String ipv6ToString(byte[] data, int offset) {
        StringBuilder sb = new StringBuilder(39);
        for (int i = 0; i < 16; i += 2) {
            if (i > 0)
                sb.append(':');
            int group = ((data[offset + i] & 0xFF) << 8) | (data[offset + i + 1] & 0xFF);
            sb.append(String.format("%x", group));
        }
        return sb.toString();
    }
}
