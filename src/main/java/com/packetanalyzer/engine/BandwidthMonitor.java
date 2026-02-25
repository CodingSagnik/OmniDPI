package com.packetanalyzer.engine;

import com.packetanalyzer.types.AppType;

import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Thread-safe per-AppType bandwidth accumulator.
 *
 * Any FastPathProcessor thread calls record() on every forwarded packet.
 * ConcurrentHashMap + AtomicLong gives lock-free, accurate byte totals
 * across all FP threads without a single synchronized block.
 *
 * At the end of processing, getSummary() returns a snapshot sorted by
 * bytes descending for the final report.
 */
public class BandwidthMonitor {

    // Per-app byte totals (accumulated across all FP threads)
    private final ConcurrentHashMap<AppType, AtomicLong> bytesPerApp = new ConcurrentHashMap<>();

    // Grand total for percentage calculation
    private final AtomicLong totalBytes = new AtomicLong(0);

    /**
     * Record bytes for a forwarded packet.
     * Called from FP threads — must be thread-safe and fast.
     */
    public void record(AppType appType, int bytes) {
        if (appType == null || bytes <= 0)
            return;
        bytesPerApp
                .computeIfAbsent(appType, k -> new AtomicLong(0))
                .addAndGet(bytes);
        totalBytes.addAndGet(bytes);
    }

    /**
     * Snapshot of per-app byte counts, sorted by bytes descending.
     */
    public List<AppBandwidth> getSummary() {
        long total = totalBytes.get();
        List<AppBandwidth> result = new ArrayList<>();
        for (Map.Entry<AppType, AtomicLong> e : bytesPerApp.entrySet()) {
            long b = e.getValue().get();
            double pct = total > 0 ? 100.0 * b / total : 0.0;
            result.add(new AppBandwidth(e.getKey(), b, pct));
        }
        result.sort((a, b) -> Long.compare(b.bytes(), a.bytes()));
        return result;
    }

    public long getTotalBytes() {
        return totalBytes.get();
    }

    /**
     * Immutable snapshot entry for one AppType's bandwidth.
     *
     * @param appType Application type
     * @param bytes   Total bytes forwarded for this app type
     * @param percent Percentage of total forwarded traffic
     */
    public record AppBandwidth(AppType appType, long bytes, double percent) {

        /** Human-readable size: bytes / KB / MB / GB */
        public String formattedBytes() {
            if (bytes >= 1_000_000_000L)
                return String.format("%.2f GB", bytes / 1_000_000_000.0);
            if (bytes >= 1_000_000L)
                return String.format("%.2f MB", bytes / 1_000_000.0);
            if (bytes >= 1_000L)
                return String.format("%.2f KB", bytes / 1_000.0);
            return bytes + " B";
        }
    }
}
