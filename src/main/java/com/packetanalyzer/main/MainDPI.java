package com.packetanalyzer.main;

import com.packetanalyzer.engine.DPIEngine;

/**
 * CLI frontend for the full multi-threaded DPI engine.
 * Mirrors C++ main_dpi.cpp.
 *
 * Usage:
 * MainDPI <input.pcap> <output.pcap> [options]
 *
 * Options:
 * --block-ip <ip> Block source IP
 * --block-app <app> Block application (YouTube, Facebook, Netflix, ...)
 * --block-domain <domain> Block domain (substring or *.wildcard)
 * --block-port <port> Block destination port
 * --lbs <n> Number of load-balancer threads (default: 2)
 * --fps <n> FastPath threads per LB (default: 2)
 * --rules <file> Load blocking rules from file
 * --save-rules <file> Save rules to file after run
 * --verbose Enable verbose output
 */
public class MainDPI {

    public static void main(String[] args) {
        if (args.length < 2) {
            printUsage();
            System.exit(1);
        }

        String inputFile = args[0];
        String outputFile = args[1];

        DPIEngine.Config config = new DPIEngine.Config();

        java.util.List<String> blockIps = new java.util.ArrayList<>();
        java.util.List<String> blockApps = new java.util.ArrayList<>();
        java.util.List<String> blockDomains = new java.util.ArrayList<>();
        java.util.List<Integer> blockPorts = new java.util.ArrayList<>();
        String saveRulesFile = "";

        for (int i = 2; i < args.length; i++) {
            switch (args[i]) {
                case "--block-ip" -> {
                    if (i + 1 < args.length)
                        blockIps.add(args[++i]);
                }
                case "--block-app" -> {
                    if (i + 1 < args.length)
                        blockApps.add(args[++i]);
                }
                case "--block-domain" -> {
                    if (i + 1 < args.length)
                        blockDomains.add(args[++i]);
                }
                case "--block-port" -> {
                    if (i + 1 < args.length)
                        blockPorts.add(Integer.parseInt(args[++i]));
                }
                case "--lbs" -> {
                    if (i + 1 < args.length)
                        config.numLoadBalancers = Integer.parseInt(args[++i]);
                }
                case "--fps" -> {
                    if (i + 1 < args.length)
                        config.fpsPerLb = Integer.parseInt(args[++i]);
                }
                case "--rules" -> {
                    if (i + 1 < args.length)
                        config.rulesFile = args[++i];
                }
                case "--save-rules" -> {
                    if (i + 1 < args.length)
                        saveRulesFile = args[++i];
                }
                case "--export-csv" -> {
                    if (i + 1 < args.length)
                        config.exportCsvPath = args[++i];
                }
                case "--export-json" -> {
                    if (i + 1 < args.length)
                        config.exportJsonPath = args[++i];
                }
                case "--verbose" -> config.verbose = true;
                default -> System.err.println("Unknown option: " + args[i]);
            }
        }

        DPIEngine engine = new DPIEngine(config);

        blockIps.forEach(engine::blockIp);
        blockApps.forEach(engine::blockAppByName);
        blockDomains.forEach(engine::blockDomain);
        blockPorts.forEach(engine::blockPort);

        if (!engine.processFile(inputFile, outputFile)) {
            System.err.println("Processing failed.");
            System.exit(1);
        }

        if (!saveRulesFile.isEmpty())
            engine.saveRules(saveRulesFile);
    }

    private static void printUsage() {
        System.out.println("""

                ╔══════════════════════════════════════════════════════════════╗
                ║                    DPI ENGINE v1.0 (Java)                    ║
                ║               Deep Packet Inspection System                  ║
                ╠══════════════════════════════════════════════════════════════╣
                ║  Usage: MainDPI <input.pcap> <output.pcap> [options]         ║
                ╠══════════════════════════════════════════════════════════════╣
                ║  Options:                                                     ║
                ║   --block-ip     <ip>      Block source IP address            ║
                ║   --block-app    <app>     Block app (YouTube, Facebook ...)  ║
                ║   --block-domain <dom>     Block domain / *.wildcard          ║
                ║   --block-port   <port>    Block destination port             ║
                ║   --lbs          <n>       Load balancer threads (default: 2) ║
                ║   --fps          <n>       FP threads per LB (default: 2)    ║
                ║   --rules        <file>    Load rules from file               ║
                ║   --save-rules   <file>    Save rules to file                 ║
                ║   --export-csv   <file>    Export all flows to CSV            ║
                ║   --export-json  <file>    Export all flows to JSON           ║
                ║   --verbose                Enable verbose output               ║
                ╠══════════════════════════════════════════════════════════════╣
                ║  Example:                                                     ║
                ║   MainDPI capture.pcap out.pcap --block-app YouTube          ║
                ╚══════════════════════════════════════════════════════════════╝
                """);
    }
}
