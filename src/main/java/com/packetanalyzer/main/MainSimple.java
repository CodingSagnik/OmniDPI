package com.packetanalyzer.main;

import com.packetanalyzer.extractor.DNSExtractor;
import com.packetanalyzer.extractor.HTTPHostExtractor;
import com.packetanalyzer.extractor.SNIExtractor;
import com.packetanalyzer.parser.PacketParser;
import com.packetanalyzer.parser.ParsedPacket;
import com.packetanalyzer.pcap.PcapReader;
import com.packetanalyzer.pcap.RawPacket;
import com.packetanalyzer.types.AppType;

import java.util.Optional;

/**
 * Minimal single-threaded SNI/host extraction demo.
 * Mirrors C++ main_simple.cpp.
 *
 * Usage: MainSimple <pcap_file>
 */
public class MainSimple {

    public static void main(String[] args) {
        if (args.length < 1) {
            System.err.println("Usage: MainSimple <pcap_file>");
            System.exit(1);
        }

        PcapReader reader = new PcapReader();
        if (!reader.open(args[0]))
            System.exit(1);

        RawPacket raw = new RawPacket();
        ParsedPacket parsed = new ParsedPacket();
        int count = 0, sniCount = 0;

        while (reader.readNextPacket(raw)) {
            if (!PacketParser.parse(raw, parsed))
                continue;
            if (!parsed.hasIp || (!parsed.hasTcp && !parsed.hasUdp))
                continue;
            count++;

            int payloadOffset = parsed.payloadOffset;
            int payloadLength = parsed.payloadLength;

            if (payloadLength <= 0)
                continue;

            Optional<String> extracted = Optional.empty();
            String extType = "";

            if (parsed.destPort == 443 || parsed.destPort == 8443) {
                extracted = SNIExtractor.extract(raw.data, payloadOffset, payloadLength);
                extType = "SNI";
            }
            if (extracted.isEmpty() && parsed.destPort == 80) {
                extracted = HTTPHostExtractor.extract(raw.data, payloadOffset, payloadLength);
                extType = "HTTP-Host";
            }
            if (extracted.isEmpty() && (parsed.destPort == 53 || parsed.srcPort == 53)) {
                extracted = DNSExtractor.extractQuery(raw.data, payloadOffset, payloadLength);
                extType = "DNS";
            }

            if (extracted.isPresent()) {
                sniCount++;
                AppType app = AppType.fromSni(extracted.get());
                System.out.printf("[Pkt %4d] [%s] %s -> %s | %s → %s%n",
                        count,
                        extType,
                        parsed.srcIp + ":" + parsed.srcPort,
                        parsed.destIp + ":" + parsed.destPort,
                        extracted.get(),
                        app.toDisplayString());
            }
        }

        reader.close();
        System.out.printf("%nTotal packets: %d | Hostnames extracted: %d%n", count, sniCount);
    }
}
