package com.packetanalyzer.engine;

import com.packetanalyzer.rules.RuleManager;
import com.packetanalyzer.types.AppType;
import com.packetanalyzer.types.Connection;
import com.packetanalyzer.types.PacketAction;
import com.packetanalyzer.types.PacketJob;

import java.util.*;
import java.util.function.BiConsumer;

/**
 * Creates and manages N FastPathProcessor threads.
 * Mirrors the C++ FPManager class.
 */
public class FPManager {

    private final List<FastPathProcessor> fps = new ArrayList<>();

    public FPManager(int numFps, RuleManager ruleManager,
            BiConsumer<PacketJob, PacketAction> outputCallback) {
        this(numFps, ruleManager, outputCallback, null);
    }

    public FPManager(int numFps, RuleManager ruleManager,
            BiConsumer<PacketJob, PacketAction> outputCallback,
            BandwidthMonitor bandwidthMonitor) {
        for (int i = 0; i < numFps; i++) {
            fps.add(new FastPathProcessor(i, ruleManager, outputCallback, bandwidthMonitor));
        }
        System.out.println("[FPManager] Created " + numFps + " fast path processors");
    }

    public void startAll() {
        fps.forEach(FastPathProcessor::start);
    }

    public void stopAll() {
        fps.forEach(FastPathProcessor::stop);
    }

    public FastPathProcessor getFP(int id) {
        return fps.get(id);
    }

    public ThreadSafeQueue<PacketJob> getFPQueue(int id) {
        return fps.get(id).getInputQueue();
    }

    public int getNumFPs() {
        return fps.size();
    }

    /** Return all FP input queue pointers (for LBManager to reference). */
    public List<ThreadSafeQueue<PacketJob>> getQueuePtrs() {
        List<ThreadSafeQueue<PacketJob>> ptrs = new ArrayList<>();
        for (FastPathProcessor fp : fps)
            ptrs.add(fp.getInputQueue());
        return ptrs;
    }

    public record AggregatedStats(long totalProcessed, long totalForwarded,
            long totalDropped, long totalConnections) {
    }

    public AggregatedStats getAggregatedStats() {
        long processed = 0, forwarded = 0, dropped = 0, connections = 0;
        for (FastPathProcessor fp : fps) {
            FastPathProcessor.FPStats s = fp.getStats();
            processed += s.packetsProcessed();
            forwarded += s.packetsForwarded();
            dropped += s.packetsDropped();
            connections += s.connectionsTracked();
        }
        return new AggregatedStats(processed, forwarded, dropped, connections);
    }

    /** Aggregate app distribution across all FPs and produce a formatted report. */
    public String generateClassificationReport() {
        Map<AppType, Long> appCounts = new HashMap<>();
        long totalClassified = 0, totalUnknown = 0;

        for (FastPathProcessor fp : fps) {
            fp.getConnectionTracker().forEach(conn -> {
                appCounts.merge(conn.appType, 1L, Long::sum);
            });
        }

        long total = appCounts.values().stream().mapToLong(Long::longValue).sum();
        totalUnknown = appCounts.getOrDefault(AppType.UNKNOWN, 0L);
        totalClassified = total - totalUnknown;

        List<Map.Entry<AppType, Long>> sorted = new ArrayList<>(appCounts.entrySet());
        sorted.sort((a, b) -> Long.compare(b.getValue(), a.getValue()));

        double classifiedPct = total > 0 ? 100.0 * totalClassified / total : 0;
        double unknownPct = total > 0 ? 100.0 * totalUnknown / total : 0;

        StringBuilder sb = new StringBuilder();
        sb.append("\n╔══════════════════════════════════════════════════════════════╗\n");
        sb.append("║                 APPLICATION CLASSIFICATION REPORT             ║\n");
        sb.append("╠══════════════════════════════════════════════════════════════╣\n");
        sb.append(String.format("║ Total Connections:    %10d                           ║\n", total));
        sb.append(String.format("║ Classified:           %10d (%.1f%%)                  ║\n", totalClassified,
                classifiedPct));
        sb.append(
                String.format("║ Unidentified:         %10d (%.1f%%)                  ║\n", totalUnknown, unknownPct));
        sb.append("╠══════════════════════════════════════════════════════════════╣\n");
        sb.append("║                    APPLICATION DISTRIBUTION                   ║\n");
        sb.append("╠══════════════════════════════════════════════════════════════╣\n");

        for (Map.Entry<AppType, Long> e : sorted) {
            double pct = total > 0 ? 100.0 * e.getValue() / total : 0;
            int barLen = (int) (pct / 5);
            String bar = "#".repeat(barLen);
            sb.append(String.format("║ %-15s %8d %5.1f%% %-20s   ║\n",
                    e.getKey().toDisplayString(), e.getValue(), pct, bar));
        }
        sb.append("╠══════════════════════════════════════════════════════════════╣\n");
        sb.append("║                     JA3 FINGERPRINT SUMMARY                  ║\n");
        sb.append("╠══════════════════════════════════════════════════════════════╣\n");

        // Collect unique JA3 hashes across all FPs
        Map<String, String> ja3Seen = new java.util.LinkedHashMap<>();
        for (FastPathProcessor fp : fps) {
            fp.getConnectionTracker().forEach(conn -> {
                if (!conn.ja3Hash.isEmpty())
                    ja3Seen.putIfAbsent(conn.ja3Hash, conn.ja3Client);
            });
        }
        if (ja3Seen.isEmpty()) {
            sb.append("║  No TLS ClientHellos observed (no JA3 hashes computed)       ║\n");
        } else {
            for (Map.Entry<String, String> e : ja3Seen.entrySet()) {
                String label = e.getValue().isEmpty() ? "(unknown client)" : e.getValue();
                sb.append(String.format("║  %-32s %-27s║%n", e.getKey(), label));
            }
        }
        sb.append("╚══════════════════════════════════════════════════════════════╝\n");
        return sb.toString();
    }

    /** App type → connection count across all FP threads. */
    public Map<AppType, Long> getAppDistribution() {
        Map<AppType, Long> dist = new HashMap<>();
        for (FastPathProcessor fp : fps)
            fp.getConnectionTracker().forEach(c -> dist.merge(c.appType, 1L, Long::sum));
        return dist;
    }

    /** Unique JA3 hashes seen across all FPs: hash → client name. */
    public Map<String, String> getJa3Map() {
        Map<String, String> ja3 = new LinkedHashMap<>();
        for (FastPathProcessor fp : fps)
            fp.getConnectionTracker().forEach(c -> {
                if (!c.ja3Hash.isEmpty())
                    ja3.putIfAbsent(c.ja3Hash, c.ja3Client);
            });
        return ja3;
    }

    /** All connections across all FP threads. */
    public List<Connection> getAllConnections() {
        List<Connection> all = new ArrayList<>();
        for (FastPathProcessor fp : fps)
            all.addAll(fp.getConnectionTracker().getAllConnections());
        return all;
    }
}
