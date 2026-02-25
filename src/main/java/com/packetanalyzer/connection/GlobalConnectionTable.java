package com.packetanalyzer.connection;

import com.packetanalyzer.types.AppType;
import com.packetanalyzer.types.Connection;

import java.util.*;
import java.util.concurrent.locks.ReadWriteLock;
import java.util.concurrent.locks.ReentrantReadWriteLock;

/**
 * Aggregates connection statistics from all FP threads.
 * Mirrors the C++ GlobalConnectionTable class.
 *
 * Uses ReadWriteLock so the reader thread can safely report stats while
 * FP threads are still running (same as std::shared_mutex in C++).
 */
public class GlobalConnectionTable {

    private final ConnectionTracker[] trackers;
    private final ReadWriteLock lock = new ReentrantReadWriteLock();

    public GlobalConnectionTable(int numFps) {
        this.trackers = new ConnectionTracker[numFps];
    }

    public void registerTracker(int fpId, ConnectionTracker tracker) {
        lock.writeLock().lock();
        try {
            if (fpId < trackers.length)
                trackers[fpId] = tracker;
        } finally {
            lock.writeLock().unlock();
        }
    }

    /** Aggregate stats from all registered FP trackers. */
    public GlobalStats getGlobalStats() {
        lock.readLock().lock();
        try {
            long totalActive = 0, totalSeen = 0;
            Map<AppType, Long> appDist = new HashMap<>();
            Map<String, Integer> domainCounts = new HashMap<>();

            for (ConnectionTracker t : trackers) {
                if (t == null)
                    continue;
                ConnectionTracker.TrackerStats ts = t.getStats();
                totalActive += ts.activeConnections();
                totalSeen += ts.totalConnectionsSeen();

                t.forEach(conn -> {
                    appDist.merge(conn.appType, 1L, Long::sum);
                    if (!conn.sni.isEmpty()) {
                        domainCounts.merge(conn.sni, 1, Integer::sum);
                    }
                });
            }

            // Top-20 domains by frequency
            List<Map.Entry<String, Integer>> sorted = new ArrayList<>(domainCounts.entrySet());
            sorted.sort((a, b) -> b.getValue() - a.getValue());
            List<Map.Entry<String, Integer>> topDomains = sorted.subList(0, Math.min(20, sorted.size()));

            return new GlobalStats(totalActive, totalSeen, appDist, topDomains);
        } finally {
            lock.readLock().unlock();
        }
    }

    /** Produce a formatted report string (matching C++ generateReport). */
    public String generateReport() {
        GlobalStats stats = getGlobalStats();
        StringBuilder sb = new StringBuilder();
        sb.append("\n╔══════════════════════════════════════════════════════════════╗\n");
        sb.append("║               CONNECTION STATISTICS REPORT                    ║\n");
        sb.append("╠══════════════════════════════════════════════════════════════╣\n");
        sb.append(String.format("║ Active Connections:     %10d                          ║\n",
                stats.totalActiveConnections));
        sb.append(String.format("║ Total Connections Seen: %10d                          ║\n",
                stats.totalConnectionsSeen));

        sb.append("╠══════════════════════════════════════════════════════════════╣\n");
        sb.append("║                    APPLICATION BREAKDOWN                      ║\n");
        sb.append("╠══════════════════════════════════════════════════════════════╣\n");

        long total = stats.appDistribution.values().stream().mapToLong(Long::longValue).sum();
        List<Map.Entry<AppType, Long>> sorted = new ArrayList<>(stats.appDistribution.entrySet());
        sorted.sort((a, b) -> Long.compare(b.getValue(), a.getValue()));
        for (Map.Entry<AppType, Long> e : sorted) {
            double pct = total > 0 ? 100.0 * e.getValue() / total : 0;
            sb.append(String.format("║ %-20s %10d (%5.1f%%)           ║\n",
                    e.getKey().toDisplayString(), e.getValue(), pct));
        }

        if (!stats.topDomains.isEmpty()) {
            sb.append("╠══════════════════════════════════════════════════════════════╣\n");
            sb.append("║                      TOP DOMAINS                             ║\n");
            sb.append("╠══════════════════════════════════════════════════════════════╣\n");
            for (Map.Entry<String, Integer> e : stats.topDomains) {
                String d = e.getKey().length() > 35 ? e.getKey().substring(0, 32) + "..." : e.getKey();
                sb.append(String.format("║ %-40s %10d           ║\n", d, e.getValue()));
            }
        }
        sb.append("╚══════════════════════════════════════════════════════════════╝\n");
        return sb.toString();
    }

    public record GlobalStats(
            long totalActiveConnections,
            long totalConnectionsSeen,
            Map<AppType, Long> appDistribution,
            List<Map.Entry<String, Integer>> topDomains) {
    }
}
