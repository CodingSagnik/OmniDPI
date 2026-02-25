package com.packetanalyzer.engine;

import com.packetanalyzer.connection.GlobalConnectionTable;
import com.packetanalyzer.export.FlowExporter;
import com.packetanalyzer.parser.PacketParser;
import com.packetanalyzer.parser.ParsedPacket;
import com.packetanalyzer.pcap.PcapReader;
import com.packetanalyzer.pcap.RawPacket;
import com.packetanalyzer.rules.RuleManager;
import com.packetanalyzer.types.*;

import java.io.*;
import java.util.*;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Top-level DPI engine orchestrator.
 * Mirrors the C++ DPIEngine class exactly.
 *
 * Pipeline: Reader → LBManager → FPManager → OutputWriter
 *
 * All thread lifecycle managed here:
 * initialize() → processFile() → (start, readLoop, stop) → printReport()
 */
public class DPIEngine {

    // ---- Configuration ----
    /**
     * Structured result DTO — everything the web dashboard needs.
     * Collected after processFile() completes via getWebResult().
     */
    public record WebResult(
            long totalPackets, long totalBytes,
            long tcpPackets, long udpPackets, long ipv6Packets,
            long forwarded, long dropped, long connections,
            long processingMs,
            Map<String, Long> appDistribution, // displayName → count
            List<BandwidthMonitor.AppBandwidth> bandwidth,
            Map<String, String> ja3Map, // hash → clientName
            List<Connection> flows) {
    }

    public static class Config {
        public int numLoadBalancers = 2;
        public int fpsPerLb = 2;
        public int queueSize = 10_000;
        public String rulesFile = "";
        public boolean verbose = false;
        // Feature 4: bandwidth tracking
        public boolean trackBandwidth = true;
        // Feature 5: flow export
        public String exportCsvPath = "";
        public String exportJsonPath = "";
    }

    // ---- Components ----
    private final Config config;
    private final RuleManager ruleManager;
    private final GlobalConnectionTable globalTable;
    private FPManager fpManager;
    private LBManager lbManager;
    private final DPIStats stats = new DPIStats();
    private final BandwidthMonitor bandwidthMonitor = new BandwidthMonitor();
    private long processingStartMs = 0; // set at start of processFile()

    // Output
    private final ThreadSafeQueue<PacketJob> outputQueue = new ThreadSafeQueue<>(10_000);
    private OutputStream outputStream;
    private final Object outputMutex = new Object();
    private Thread outputThread;
    private final AtomicBoolean outputRunning = new AtomicBoolean(false);

    public DPIEngine(Config config) {
        this.config = config;
        this.ruleManager = new RuleManager();
        int totalFps = config.numLoadBalancers * config.fpsPerLb;
        this.globalTable = new GlobalConnectionTable(totalFps);
        initialize();
    }

    private void initialize() {
        int totalFps = config.numLoadBalancers * config.fpsPerLb;

        System.out.println("\n╔══════════════════════════════════════════════════════════════╗");
        System.out.println("║                    DPI ENGINE v1.0 (Java)                    ║");
        System.out.println("╠══════════════════════════════════════════════════════════════╣");
        System.out.printf("║ Load Balancers:  %2d    FPs per LB:  %2d    Total FPs:  %2d     ║%n",
                config.numLoadBalancers, config.fpsPerLb, totalFps);
        System.out.println("╚══════════════════════════════════════════════════════════════╝\n");

        // FP threads — each FP's output callback pushes accepted packets to the output
        // queue
        BandwidthMonitor monitor = config.trackBandwidth ? bandwidthMonitor : null;
        fpManager = new FPManager(totalFps, ruleManager, (job, action) -> {
            if (action == PacketAction.FORWARD) {
                outputQueue.push(job);
                stats.forwardedPackets.incrementAndGet();
            } else {
                stats.droppedPackets.incrementAndGet();
            }
        }, monitor);

        // FP trackers registered in global table
        for (int i = 0; i < totalFps; i++) {
            globalTable.registerTracker(i, fpManager.getFP(i).getConnectionTracker());
        }

        // LB threads — wired to FP queues
        lbManager = new LBManager(config.numLoadBalancers, config.fpsPerLb,
                fpManager.getQueuePtrs());

        if (!config.rulesFile.isEmpty())
            ruleManager.loadRules(config.rulesFile);
    }

    // ---- Public rule API ----

    public void blockIp(String ip) {
        ruleManager.blockIp(ip);
    }

    public void unblockIp(String ip) {
        ruleManager.unblockIp(ip);
    }

    public void blockApp(AppType app) {
        ruleManager.blockApp(app);
    }

    public void unblockApp(AppType app) {
        ruleManager.unblockApp(app);
    }

    public void blockAppByName(String n) {
        ruleManager.blockAppByName(n);
    }

    public void blockDomain(String d) {
        ruleManager.blockDomain(d);
    }

    public void unblockDomain(String d) {
        ruleManager.unblockDomain(d);
    }

    public void blockPort(int port) {
        ruleManager.blockPort(port);
    }

    public void loadRules(String f) {
        ruleManager.loadRules(f);
    }

    public void saveRules(String f) {
        ruleManager.saveRules(f);
    }

    public RuleManager getRuleManager() {
        return ruleManager;
    }

    // ---- Processing pipeline ----

    /**
     * Process an entire PCAP file: read → classify → filter → write output.
     * 
     * @param inputFile  Path to the input .pcap
     * @param outputFile Path for the output .pcap (filtered/allowed packets only)
     * @return true if processing succeeded
     */
    public boolean processFile(String inputFile, String outputFile) {
        processingStartMs = System.currentTimeMillis();
        PcapReader reader = new PcapReader();
        if (!reader.open(inputFile))
            return false;

        try {
            outputStream = new BufferedOutputStream(new FileOutputStream(outputFile));
            PcapReader.writeGlobalHeader(outputStream, reader.getGlobalHeader());
        } catch (IOException e) {
            System.err.println("Cannot open output file: " + e.getMessage());
            reader.close();
            return false;
        }

        start();

        System.out.println("[Reader] Processing packets from " + inputFile + " ...");
        RawPacket raw = new RawPacket();
        ParsedPacket parsed = new ParsedPacket();
        int pktId = 0;

        while (reader.readNextPacket(raw)) {
            if (!PacketParser.parse(raw, parsed))
                continue;
            if (!parsed.hasIp || (!parsed.hasTcp && !parsed.hasUdp))
                continue;

            PacketJob job = buildJob(raw, parsed, pktId++);
            stats.totalPackets.incrementAndGet();
            stats.totalBytes.addAndGet(job.data.length);
            if (parsed.hasTcp)
                stats.tcpPackets.incrementAndGet();
            else
                stats.udpPackets.incrementAndGet();
            if (parsed.isIpv6) // Feature 6: IPv6 counter
                stats.ipv6Packets.incrementAndGet();

            // Route to appropriate LB
            LoadBalancer lb = lbManager.getLBForPacket(job.tuple);
            lb.getInputQueue().push(job);
        }

        System.out.println("[Reader] Done reading " + pktId + " IP/TCP+UDP packets");
        reader.close();

        stop(outputFile);
        return true;
    }

    private void start() {
        // Start output writer thread
        outputRunning.set(true);
        outputThread = new Thread(() -> {
            while (outputRunning.get() || !outputQueue.isEmpty()) {
                PacketJob job = outputQueue.popWithTimeout(50);
                if (job == null)
                    continue;
                synchronized (outputMutex) {
                    try {
                        PcapReader.writePacket(outputStream, job.tsSec, job.tsUsec, job.data);
                    } catch (IOException e) {
                        System.err.println("[OutputWriter] Write error: " + e.getMessage());
                    }
                }
            }
        }, "OutputWriter");
        outputThread.setDaemon(true);
        outputThread.start();

        fpManager.startAll();
        lbManager.startAll();
    }

    private void stop(String outputFile) {
        // Give queues time to drain
        try {
            Thread.sleep(500);
        } catch (InterruptedException ignored) {
        }

        // Stop in reverse order
        lbManager.stopAll();
        fpManager.stopAll();
        outputRunning.set(false);
        outputQueue.shutdown();
        try {
            if (outputThread != null)
                outputThread.join(2000);
        } catch (InterruptedException ignored) {
        }

        try {
            synchronized (outputMutex) {
                if (outputStream != null) {
                    outputStream.flush();
                    outputStream.close();
                }
            }
        } catch (IOException e) {
            System.err.println("Error closing output: " + e.getMessage());
        }

        printReport();
        System.out.println("\nOutput written to: " + outputFile);

        // Feature 5: Flow export (CSV / JSON)
        if (!config.exportCsvPath.isEmpty() || !config.exportJsonPath.isEmpty()) {
            java.util.List<Connection> allConns = new java.util.ArrayList<>();
            for (int i = 0; i < config.numLoadBalancers * config.fpsPerLb; i++)
                allConns.addAll(fpManager.getFP(i).getConnectionTracker().getAllConnections());
            if (!config.exportCsvPath.isEmpty())
                FlowExporter.exportCsv(allConns, config.exportCsvPath);
            if (!config.exportJsonPath.isEmpty())
                FlowExporter.exportJson(allConns, config.exportJsonPath);
        }
    }

    /**
     * Build a WebResult DTO after processFile() completes.
     * Called by the web server to serialise results as JSON.
     */
    public WebResult getWebResult() {
        long ms = System.currentTimeMillis() - processingStartMs;
        Map<String, Long> dist = new java.util.LinkedHashMap<>();
        fpManager.getAppDistribution()
                .entrySet().stream()
                .sorted((a, b) -> Long.compare(b.getValue(), a.getValue()))
                .forEach(e -> dist.put(e.getKey().toDisplayString(), e.getValue()));
        return new WebResult(
                stats.totalPackets.get(), stats.totalBytes.get(),
                stats.tcpPackets.get(), stats.udpPackets.get(), stats.ipv6Packets.get(),
                stats.forwardedPackets.get(), stats.droppedPackets.get(),
                fpManager.getAggregatedStats().totalConnections(),
                ms,
                dist,
                bandwidthMonitor.getSummary(),
                fpManager.getJa3Map(),
                fpManager.getAllConnections());
    }

    // ---- Reporting ----

    private void printReport() {
        FPManager.AggregatedStats fps = fpManager.getAggregatedStats();
        RuleManager.RuleStats rs = ruleManager.getStats();

        System.out.println("\n╔══════════════════════════════════════════════════════════════╗");
        System.out.println("║                     PROCESSING REPORT                         ║");
        System.out.println("╠══════════════════════════════════════════════════════════════╣");
        System.out.printf("║ Total Packets In:      %12d                          ║%n", stats.totalPackets.get());
        System.out.printf("║ Total Bytes:           %12d                          ║%n", stats.totalBytes.get());
        System.out.printf("║ TCP Packets:           %12d                          ║%n", stats.tcpPackets.get());
        System.out.printf("║ UDP Packets:           %12d                          ║%n", stats.udpPackets.get());
        System.out.printf("║ IPv6 Packets:          %12d                          ║%n", stats.ipv6Packets.get());
        System.out.println("╠══════════════════════════════════════════════════════════════╣");
        System.out.printf("║ Forwarded:             %12d                          ║%n", stats.forwardedPackets.get());
        System.out.printf("║ Dropped:               %12d                          ║%n", stats.droppedPackets.get());
        System.out.printf("║ Active Connections:     %12d                          ║%n", fps.totalConnections());
        System.out.println("╠══════════════════════════════════════════════════════════════╣");
        System.out.println("║ BLOCKING RULES                                                ║");
        System.out.printf("║   IPs:                 %12d                          ║%n", rs.blockedIps());
        System.out.printf("║   Apps:                %12d                          ║%n", rs.blockedApps());
        System.out.printf("║   Domains:             %12d                          ║%n", rs.blockedDomains());
        System.out.printf("║   Ports:               %12d                          ║%n", rs.blockedPorts());
        System.out.println("╚══════════════════════════════════════════════════════════════╝");

        System.out.print(fpManager.generateClassificationReport());

        // Feature 4: Bandwidth report
        if (config.trackBandwidth) {
            java.util.List<BandwidthMonitor.AppBandwidth> bw = bandwidthMonitor.getSummary();
            if (!bw.isEmpty()) {
                System.out.println("\n╔══════════════════════════════════════════════════════════════╗");
                System.out.println("║                  BANDWIDTH BY APPLICATION                     ║");
                System.out.println("╠══════════════════════════════════════════════════════════════╣");
                for (BandwidthMonitor.AppBandwidth b : bw) {
                    int bar = (int) (b.percent() / 5);
                    System.out.printf("║ %-15s %12s %5.1f%% %-15s      ║%n",
                            b.appType().toDisplayString(), b.formattedBytes(), b.percent(), "#".repeat(bar));
                }
                System.out.println("╚══════════════════════════════════════════════════════════════╝");
            }
        }
    }

    /** Build a PacketJob from a successfully parsed packet. */
    private PacketJob buildJob(RawPacket raw, ParsedPacket parsed, int id) {
        PacketJob job = new PacketJob();
        job.packetId = id;
        job.tsSec = raw.header.tsSec;
        job.tsUsec = raw.header.tsUsec;
        job.data = Arrays.copyOf(raw.data, raw.data.length);
        job.tcpFlags = parsed.tcpFlags;

        // Build five-tuple
        job.tuple = new FiveTuple(
                PacketParser.parseIpToInt(parsed.srcIp),
                PacketParser.parseIpToInt(parsed.destIp),
                parsed.srcPort,
                parsed.destPort,
                (byte) parsed.protocol);

        // Offsets
        job.ethOffset = 0;
        job.ipOffset = 14;
        job.transportOffset = parsed.payloadOffset - parsed.payloadLength == 0
                ? parsed.payloadOffset
                : (parsed.payloadOffset - parsed.payloadLength);
        job.payloadOffset = parsed.payloadOffset;
        job.payloadLength = parsed.payloadLength;

        return job;
    }

    public DPIStats getStats() {
        return stats;
    }
}
