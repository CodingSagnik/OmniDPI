package com.packetanalyzer.connection;

import com.packetanalyzer.types.*;

import java.time.Instant;
import java.util.*;

/**
 * Per-FastPathProcessor flow table.
 * Each FP thread owns its own ConnectionTracker — no sharing, no
 * synchronization needed.
 * Mirrors the C++ ConnectionTracker class exactly.
 */
public class ConnectionTracker {

    private final int fpId;
    private final int maxConnections;
    private final Map<FiveTuple, Connection> connections = new HashMap<>();

    // Statistics (not atomic — single-threaded per-FP access)
    private long totalSeen = 0;
    private long classifiedCount = 0;
    private long blockedCount = 0;

    public ConnectionTracker(int fpId) {
        this(fpId, 100_000);
    }

    public ConnectionTracker(int fpId, int maxConnections) {
        this.fpId = fpId;
        this.maxConnections = maxConnections;
    }

    /**
     * Return an existing connection or create a new NEW-state entry.
     */
    public Connection getOrCreateConnection(FiveTuple tuple) {
        Connection conn = connections.get(tuple);
        if (conn != null)
            return conn;

        if (connections.size() >= maxConnections) {
            evictOldest();
        }

        conn = new Connection(tuple);
        connections.put(tuple, conn);
        totalSeen++;
        return conn;
    }

    /**
     * Return an existing connection (also checking the reverse tuple for
     * bidirectional flow matching). Returns null if not found.
     */
    public Connection getConnection(FiveTuple tuple) {
        Connection conn = connections.get(tuple);
        if (conn != null)
            return conn;
        return connections.get(tuple.reverse());
    }

    /** Update per-connection counters after receiving a packet. */
    public void updateConnection(Connection conn, int packetSize, boolean isOutbound) {
        if (conn == null)
            return;
        conn.lastSeen = Instant.now();
        if (isOutbound) {
            conn.packetsOut++;
            conn.bytesOut += packetSize;
        } else {
            conn.packetsIn++;
            conn.bytesIn += packetSize;
        }
    }

    /** Mark connection as classified with the detected application type. */
    public void classifyConnection(Connection conn, AppType app, String sni) {
        if (conn == null || conn.state == ConnectionState.CLASSIFIED)
            return;
        conn.appType = app;
        conn.sni = sni == null ? "" : sni;
        conn.state = ConnectionState.CLASSIFIED;
        classifiedCount++;
    }

    /** Mark connection as blocked — all future packets will be dropped. */
    public void blockConnection(Connection conn) {
        if (conn == null)
            return;
        conn.state = ConnectionState.BLOCKED;
        conn.action = PacketAction.DROP;
        blockedCount++;
    }

    /** Mark a connection as closed. */
    public void closeConnection(FiveTuple tuple) {
        Connection conn = connections.get(tuple);
        if (conn != null)
            conn.state = ConnectionState.CLOSED;
    }

    /**
     * Remove stale connections (older than timeoutSeconds or in CLOSED state).
     * 
     * @return number of entries removed.
     */
    public int cleanupStale(int timeoutSeconds) {
        Instant cutoff = Instant.now().minusSeconds(timeoutSeconds);
        int removed = 0;
        Iterator<Map.Entry<FiveTuple, Connection>> it = connections.entrySet().iterator();
        while (it.hasNext()) {
            Connection conn = it.next().getValue();
            if (conn.state == ConnectionState.CLOSED || conn.lastSeen.isBefore(cutoff)) {
                it.remove();
                removed++;
            }
        }
        return removed;
    }

    /** Return all connections as a list (for reporting). */
    public List<Connection> getAllConnections() {
        return new ArrayList<>(connections.values());
    }

    public int getActiveCount() {
        return connections.size();
    }

    /** Iterate all connections via callback (for reporting). */
    public void forEach(java.util.function.Consumer<Connection> action) {
        connections.values().forEach(action);
    }

    public void clear() {
        connections.clear();
    }

    public TrackerStats getStats() {
        return new TrackerStats(connections.size(), totalSeen, classifiedCount, blockedCount);
    }

    /** Evict the connection with the oldest lastSeen timestamp (O(n) scan). */
    private void evictOldest() {
        FiveTuple oldestKey = null;
        Instant oldestTime = Instant.now();
        for (Map.Entry<FiveTuple, Connection> e : connections.entrySet()) {
            if (e.getValue().lastSeen.isBefore(oldestTime)) {
                oldestTime = e.getValue().lastSeen;
                oldestKey = e.getKey();
            }
        }
        if (oldestKey != null)
            connections.remove(oldestKey);
    }

    public record TrackerStats(long activeConnections, long totalConnectionsSeen,
            long classifiedConnections, long blockedConnections) {
    }
}
