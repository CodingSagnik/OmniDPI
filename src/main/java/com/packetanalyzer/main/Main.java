package com.packetanalyzer.main;

import com.packetanalyzer.parser.PacketParser;
import com.packetanalyzer.parser.ParsedPacket;
import com.packetanalyzer.pcap.PcapReader;
import com.packetanalyzer.pcap.RawPacket;

import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;

/**
 * Simple packet viewer — reads a PCAP and prints layer-by-layer details to
 * stdout.
 * Mirrors C++ main.cpp.
 *
 * Usage: Main <pcap_file> [max_packets]
 */
public class Main {

    private static final DateTimeFormatter TS_FMT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss")
            .withZone(ZoneId.systemDefault());

    public static void main(String[] args) {
        if (args.length < 1) {
            System.err.println("Usage: Main <pcap_file> [max_packets]");
            System.exit(1);
        }
        String pcapFile = args[0];
        int maxPackets = args.length >= 2 ? Integer.parseInt(args[1]) : Integer.MAX_VALUE;

        PcapReader reader = new PcapReader();
        if (!reader.open(pcapFile))
            System.exit(1);

        RawPacket raw = new RawPacket();
        ParsedPacket parsed = new ParsedPacket();
        int pktNum = 0;

        while (reader.readNextPacket(raw) && pktNum < maxPackets) {
            pktNum++;
            if (!PacketParser.parse(raw, parsed)) {
                System.out.println("\n========== Packet #" + pktNum + " ==========");
                System.out.println("(Failed to parse)");
                continue;
            }
            printPacketSummary(parsed, pktNum);
        }

        reader.close();
        System.out.println("\n\nTotal packets read: " + pktNum);
    }

    private static void printPacketSummary(ParsedPacket pkt, int num) {
        System.out.println("\n========== Packet #" + num + " ==========");
        Instant ts = Instant.ofEpochSecond(pkt.timestampSec, pkt.timestampUsec * 1000);
        System.out.printf("Time: %s.%06d%n", TS_FMT.format(ts), pkt.timestampUsec);

        // Ethernet
        System.out.println("[Ethernet]");
        System.out.println("  Src MAC:  " + pkt.srcMac);
        System.out.println("  Dst MAC:  " + pkt.destMac);
        System.out.printf("  EtherType: 0x%04X%n", pkt.etherType);

        // IP
        if (pkt.hasIp) {
            System.out.println("[IPv" + pkt.ipVersion + "]");
            System.out.println("  Src IP:   " + pkt.srcIp);
            System.out.println("  Dst IP:   " + pkt.destIp);
            System.out.println("  Protocol: " + PacketParser.protocolToString(pkt.protocol));
            System.out.println("  TTL:      " + pkt.ttl);
        }

        // TCP
        if (pkt.hasTcp) {
            System.out.println("[TCP]");
            System.out.println("  Src Port: " + pkt.srcPort);
            System.out.println("  Dst Port: " + pkt.destPort);
            System.out.printf("  Seq:      %d%n", pkt.seqNumber);
            System.out.printf("  Ack:      %d%n", pkt.ackNumber);
            System.out.println("  Flags:    " + PacketParser.tcpFlagsToString(pkt.tcpFlags));
        }

        // UDP
        if (pkt.hasUdp) {
            System.out.println("[UDP]");
            System.out.println("  Src Port: " + pkt.srcPort);
            System.out.println("  Dst Port: " + pkt.destPort);
        }

        System.out.println("  Payload:  " + pkt.payloadLength + " bytes");
    }
}
