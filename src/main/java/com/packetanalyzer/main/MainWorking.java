package com.packetanalyzer.main;

import com.packetanalyzer.extractor.DNSExtractor;
import com.packetanalyzer.extractor.HTTPHostExtractor;
import com.packetanalyzer.extractor.SNIExtractor;
import com.packetanalyzer.parser.PacketParser;
import com.packetanalyzer.parser.ParsedPacket;
import com.packetanalyzer.pcap.PcapReader;
import com.packetanalyzer.pcap.RawPacket;
import com.packetanalyzer.rules.RuleManager;
import com.packetanalyzer.types.AppType;

import java.io.*;
import java.util.*;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Functional single-threaded DPI engine.
 * Mirrors C++ main_working.cpp — complete DPI pipeline without threading
 * complexity.
 *
 * Usage: MainWorking <input.pcap> <output.pcap> [--block-ip <ip>] [--block-app
 * <app>] [--block-domain <dom>]
 */
public class MainWorking {

    // Simple flow state
    record FlowEntry(AppType appType, String sni, boolean blocked) {
    }

    public static void main(String[] args) throws IOException {
        if (args.length < 2) {
            printUsage(args.length > 0 ? args[0] : "MainWorking");
            System.exit(1);
        }

        String inputFile = args[0];
        String outputFile = args[1];

        RuleManager rules = new RuleManager();
        for (int i = 2; i < args.length; i++) {
            switch (args[i]) {
                case "--block-ip" -> {
                    if (i + 1 < args.length)
                        rules.blockIp(args[++i]);
                }
                case "--block-app" -> {
                    if (i + 1 < args.length)
                        rules.blockAppByName(args[++i]);
                }
                case "--block-domain" -> {
                    if (i + 1 < args.length)
                        rules.blockDomain(args[++i]);
                }
                case "--block-port" -> {
                    if (i + 1 < args.length)
                        rules.blockPort(Integer.parseInt(args[++i]));
                }
            }
        }

        PcapReader reader = new PcapReader();
        if (!reader.open(inputFile))
            System.exit(1);

        OutputStream out = new BufferedOutputStream(new FileOutputStream(outputFile));
        PcapReader.writeGlobalHeader(out, reader.getGlobalHeader());

        // Flow table: FiveTuple hash → FlowEntry
        Map<String, Map.Entry<AppType, String>> flows = new HashMap<>();

        AtomicLong total = new AtomicLong(), forwarded = new AtomicLong(),
                dropped = new AtomicLong(), tcp = new AtomicLong(),
                udp = new AtomicLong(), sniFound = new AtomicLong();
        Map<AppType, Long> appCounts = new HashMap<>();
        Map<String, AppType> detectedSnis = new LinkedHashMap<>();

        RawPacket raw = new RawPacket();
        ParsedPacket parsed = new ParsedPacket();

        while (reader.readNextPacket(raw)) {
            if (!PacketParser.parse(raw, parsed))
                continue;
            if (!parsed.hasIp)
                continue;

            total.incrementAndGet();
            if (parsed.hasTcp)
                tcp.incrementAndGet();
            else if (parsed.hasUdp)
                udp.incrementAndGet();
            if (!parsed.hasTcp && !parsed.hasUdp)
                continue;

            // Build flow key
            String flowKey = parsed.srcIp + ":" + parsed.srcPort + "->" +
                    parsed.destIp + ":" + parsed.destPort + "/" + parsed.protocol;

            // Lookup or classify this flow
            Map.Entry<AppType, String> flow = flows.get(flowKey);
            AppType app = AppType.UNKNOWN;
            String sni = "";

            if (flow == null) {
                // Try SNI extraction
                if (parsed.destPort == 443 && parsed.payloadLength > 0) {
                    Optional<String> s = SNIExtractor.extract(raw.data, parsed.payloadOffset, parsed.payloadLength);
                    if (s.isPresent()) {
                        sni = s.get();
                        app = AppType.fromSni(sni);
                        sniFound.incrementAndGet();
                        detectedSnis.put(sni, app);
                    } else {
                        app = AppType.HTTPS;
                    }
                } else if (parsed.destPort == 80 && parsed.payloadLength > 0) {
                    Optional<String> h = HTTPHostExtractor.extract(raw.data, parsed.payloadOffset,
                            parsed.payloadLength);
                    if (h.isPresent()) {
                        sni = h.get();
                        app = AppType.fromSni(sni);
                        sniFound.incrementAndGet();
                        detectedSnis.put(sni, app);
                    } else {
                        app = AppType.HTTP;
                    }
                } else if (parsed.destPort == 53 || parsed.srcPort == 53) {
                    Optional<String> d = DNSExtractor.extractQuery(raw.data, parsed.payloadOffset,
                            parsed.payloadLength);
                    sni = d.orElse("");
                    app = AppType.DNS;
                }

                Map.Entry<AppType, String> entry = Map.entry(app, sni);
                flows.put(flowKey, entry);
                // Also match reverse direction
                String revKey = parsed.destIp + ":" + parsed.destPort + "->" +
                        parsed.srcIp + ":" + parsed.srcPort + "/" + parsed.protocol;
                flows.put(revKey, entry);
                flow = entry;
            }

            app = flow.getKey();
            sni = flow.getValue();

            // Check rules
            boolean blocked = rules.shouldBlock(
                    RuleManager.parseIp(parsed.srcIp),
                    parsed.destPort, app, sni).isPresent();

            appCounts.merge(app, 1L, Long::sum);

            if (blocked) {
                dropped.incrementAndGet();
            } else {
                forwarded.incrementAndGet();
                PcapReader.writePacket(out, raw.header.tsSec, raw.header.tsUsec, raw.data);
            }
        }

        out.flush();
        out.close();
        reader.close();

        // ---- Report ----
        System.out.println("\n╔══════════════════════════════════════════════════════════════╗");
        System.out.println("║                    PROCESSING COMPLETE                        ║");
        System.out.println("╠══════════════════════════════════════════════════════════════╣");
        System.out.printf("║ Total Packets:    %12d                              ║%n", total.get());
        System.out.printf("║ TCP:              %12d                              ║%n", tcp.get());
        System.out.printf("║ UDP:              %12d                              ║%n", udp.get());
        System.out.printf("║ Forwarded:        %12d                              ║%n", forwarded.get());
        System.out.printf("║ Dropped:          %12d                              ║%n", dropped.get());
        System.out.printf("║ Hostnames found:  %12d                              ║%n", sniFound.get());
        System.out.println("╠══════════════════════════════════════════════════════════════╣");
        System.out.println("║               APPLICATION BREAKDOWN                           ║");
        System.out.println("╠══════════════════════════════════════════════════════════════╣");

        long totalPkts = total.get();
        List<Map.Entry<AppType, Long>> sorted = new ArrayList<>(appCounts.entrySet());
        sorted.sort((a, b) -> Long.compare(b.getValue(), a.getValue()));
        for (Map.Entry<AppType, Long> e : sorted) {
            double pct = totalPkts > 0 ? 100.0 * e.getValue() / totalPkts : 0;
            int bar = (int) (pct / 5);
            System.out.printf("║ %-15s %8d %5.1f%% %-20s    ║%n",
                    e.getKey().toDisplayString(), e.getValue(), pct, "#".repeat(bar));
        }
        System.out.println("╚══════════════════════════════════════════════════════════════╝");

        if (!detectedSnis.isEmpty()) {
            System.out.println("\n[Detected Domains/SNIs]");
            detectedSnis.forEach((s, a) -> System.out.println("  - " + s + " → " + a.toDisplayString()));
        }
        System.out.println("\nOutput written to: " + outputFile);
    }

    private static void printUsage(String prog) {
        System.out.printf("""
                %nUsage: %s <input.pcap> <output.pcap> [options]%n%n
                Options:%n
                  --block-ip     <ip>     Block source IP%n
                  --block-app    <app>    Block application (YouTube, Facebook, etc.)%n
                  --block-domain <dom>    Block domain (exact or *.wildcard)%n
                  --block-port   <port>   Block destination port%n
                %n""", prog);
    }
}
