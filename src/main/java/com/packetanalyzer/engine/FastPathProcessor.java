package com.packetanalyzer.engine;

import com.packetanalyzer.connection.ConnectionTracker;
import com.packetanalyzer.extractor.DNSExtractor;
import com.packetanalyzer.extractor.ECHDetector;
import com.packetanalyzer.extractor.HTTPHostExtractor;
import com.packetanalyzer.extractor.JA3Database;
import com.packetanalyzer.extractor.JA3Fingerprinter;
import com.packetanalyzer.extractor.SNIExtractor;
import com.packetanalyzer.rules.RuleManager;
import com.packetanalyzer.types.*;

import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.BiConsumer;

/**
 * Single Fast-Path processor thread — the DPI workhorse.
 * Mirrors the C++ FastPathProcessor class exactly.
 *
 * Per packet:
 * 1. Connection lookup / creation
 * 2. Stats update
 * 3. TCP state machine
 * 4. Payload inspection (SNI → HTTP Host → DNS → port fallback)
 * 5. Rule check
 * 6. Output callback (FORWARD or DROP)
 */
public class FastPathProcessor implements Runnable {

    private final int fpId;
    final ThreadSafeQueue<PacketJob> inputQueue = new ThreadSafeQueue<>(10_000);
    private final ConnectionTracker connTracker;
    private final RuleManager ruleManager;
    private final BiConsumer<PacketJob, PacketAction> outputCallback;
    private final BandwidthMonitor bandwidthMonitor; // may be null if not used

    private final AtomicBoolean running = new AtomicBoolean(false);
    private final AtomicLong packetsProcessed = new AtomicLong(0);
    private final AtomicLong packetsForwarded = new AtomicLong(0);
    private final AtomicLong packetsDropped = new AtomicLong(0);
    private final AtomicLong sniExtractions = new AtomicLong(0);
    private final AtomicLong classificationHits = new AtomicLong(0);

    private Thread thread;

    public FastPathProcessor(int fpId, RuleManager ruleManager,
            BiConsumer<PacketJob, PacketAction> outputCallback) {
        this(fpId, ruleManager, outputCallback, null);
    }

    public FastPathProcessor(int fpId, RuleManager ruleManager,
            BiConsumer<PacketJob, PacketAction> outputCallback,
            BandwidthMonitor bandwidthMonitor) {
        this.fpId = fpId;
        this.ruleManager = ruleManager;
        this.outputCallback = outputCallback;
        this.connTracker = new ConnectionTracker(fpId);
        this.bandwidthMonitor = bandwidthMonitor;
    }

    public void start() {
        if (running.getAndSet(true))
            return;
        thread = new Thread(this, "FP-" + fpId);
        thread.setDaemon(true);
        thread.start();
        System.out.println("[FP" + fpId + "] Started");
    }

    public void stop() {
        if (!running.getAndSet(false))
            return;
        inputQueue.shutdown();
        try {
            if (thread != null)
                thread.join(2000);
        } catch (InterruptedException ignored) {
        }
        System.out.println("[FP" + fpId + "] Stopped (processed " + packetsProcessed + " packets)");
    }

    @Override
    public void run() {
        while (running.get()) {
            PacketJob job = inputQueue.popWithTimeout(100);
            if (job == null) {
                // Periodic stale connection cleanup
                connTracker.cleanupStale(300);
                continue;
            }
            packetsProcessed.incrementAndGet();
            PacketAction action = processPacket(job);
            if (outputCallback != null)
                outputCallback.accept(job, action);
            if (action == PacketAction.DROP)
                packetsDropped.incrementAndGet();
            else {
                packetsForwarded.incrementAndGet();
                // ── Bandwidth tracking ──────────────────────────────────
                if (bandwidthMonitor != null) {
                    Connection bConn = connTracker.getConnection(job.tuple);
                    AppType bApp = bConn != null ? bConn.appType : AppType.UNKNOWN;
                    bandwidthMonitor.record(bApp, job.data.length);
                }
            }
        }
    }

    // ---- Packet processing ----

    private PacketAction processPacket(PacketJob job) {
        Connection conn = connTracker.getOrCreateConnection(job.tuple);
        if (conn == null)
            return PacketAction.FORWARD;

        connTracker.updateConnection(conn, job.data.length, true /* outbound */);

        // TCP state tracking
        if (job.tuple.protocol == 6)
            updateTCPState(conn, job.tcpFlags);

        // Already blocked — fast-path drop
        if (conn.state == ConnectionState.BLOCKED)
            return PacketAction.DROP;

        // Payload inspection (only if not yet classified)
        if (conn.state != ConnectionState.CLASSIFIED && job.payloadLength > 0) {
            inspectPayload(job, conn);
        }

        return checkRules(job, conn);
    }

    private void inspectPayload(PacketJob job, Connection conn) {
        if (job.payloadLength == 0 || job.payloadOffset >= job.data.length)
            return;

        // Try TLS SNI extraction
        if (tryExtractSNI(job, conn))
            return;

        // Try HTTP Host header
        if (tryExtractHTTPHost(job, conn))
            return;

        // DNS
        int dstPort = job.tuple.dstPort & 0xFFFF;
        int srcPort = job.tuple.srcPort & 0xFFFF;
        if (dstPort == 53 || srcPort == 53) {
            Optional<String> domain = DNSExtractor.extractQuery(
                    job.data, job.payloadOffset, job.payloadLength);
            if (domain.isPresent()) {
                connTracker.classifyConnection(conn, AppType.DNS, domain.get());
                return;
            }
        }

        // Port-based fallback
        if (dstPort == 443)
            connTracker.classifyConnection(conn, AppType.HTTPS, "");
        else if (dstPort == 80)
            connTracker.classifyConnection(conn, AppType.HTTP, "");
    }

    private boolean tryExtractSNI(PacketJob job, Connection conn) {
        int dstPort = job.tuple.dstPort & 0xFFFF;
        if (dstPort != 443 && job.payloadLength < 50)
            return false;
        if (job.payloadOffset >= job.data.length || job.payloadLength == 0)
            return false;

        // ── JA3 fingerprinting (computed on every ClientHello) ──────────────
        if (SNIExtractor.isTLSClientHello(job.data, job.payloadOffset, job.payloadLength)
                && conn.ja3Hash.isEmpty()) {
            JA3Fingerprinter.JA3Result ja3 = JA3Fingerprinter.compute(job.data, job.payloadOffset, job.payloadLength);
            if (ja3 != null) {
                conn.ja3Hash = ja3.hash();
                conn.ja3Client = ja3.clientName();
                if (JA3Database.isMalware(ja3.hash())) {
                    System.out.println("[FP" + fpId + "] ⚠ MALWARE JA3 detected: "
                            + ja3.hash() + " (" + ja3.clientName() + ") → " + job.tuple);
                }
            }
        }

        // ── ECH detection — SNI is intentionally encrypted ─────────────────
        if (ECHDetector.detect(job.data, job.payloadOffset, job.payloadLength)) {
            connTracker.classifyConnection(conn, AppType.ENCRYPTED_SNI, "");
            return true;
        }

        // ── Standard SNI extraction ─────────────────────────────────────────
        Optional<String> sni = SNIExtractor.extract(job.data, job.payloadOffset, job.payloadLength);
        if (sni.isPresent()) {
            sniExtractions.incrementAndGet();
            AppType app = AppType.fromSni(sni.get());
            connTracker.classifyConnection(conn, app, sni.get());
            if (app != AppType.UNKNOWN && app != AppType.HTTPS)
                classificationHits.incrementAndGet();
            return true;
        }
        return false;
    }

    private boolean tryExtractHTTPHost(PacketJob job, Connection conn) {
        int dstPort = job.tuple.dstPort & 0xFFFF;
        if (dstPort != 80)
            return false;
        if (job.payloadOffset >= job.data.length || job.payloadLength == 0)
            return false;

        Optional<String> host = HTTPHostExtractor.extract(job.data, job.payloadOffset, job.payloadLength);
        if (host.isPresent()) {
            AppType app = AppType.fromSni(host.get());
            connTracker.classifyConnection(conn, app, host.get());
            if (app != AppType.UNKNOWN && app != AppType.HTTP)
                classificationHits.incrementAndGet();
            return true;
        }
        return false;
    }

    private PacketAction checkRules(PacketJob job, Connection conn) {
        if (ruleManager == null)
            return PacketAction.FORWARD;

        Optional<RuleManager.BlockReason> reason = ruleManager.shouldBlock(
                job.tuple.srcIp,
                job.tuple.dstPort & 0xFFFF,
                conn.appType,
                conn.sni);

        if (reason.isPresent()) {
            RuleManager.BlockReason r = reason.get();
            String detail = switch (r.type()) {
                case IP -> "IP " + r.detail();
                case APP -> "App " + r.detail();
                case DOMAIN -> "Domain " + r.detail();
                case PORT -> "Port " + r.detail();
            };
            System.out.println("[FP" + fpId + "] BLOCKED packet: " + detail);
            connTracker.blockConnection(conn);
            return PacketAction.DROP;
        }
        return PacketAction.FORWARD;
    }

    /** Mirror C++ updateTCPState(). */
    private void updateTCPState(Connection conn, byte tcpFlags) {
        boolean syn = (tcpFlags & 0x02) != 0;
        boolean ack = (tcpFlags & 0x10) != 0;
        boolean fin = (tcpFlags & 0x01) != 0;
        boolean rst = (tcpFlags & 0x04) != 0;

        if (syn) {
            if (ack)
                conn.synAckSeen = true;
            else
                conn.synSeen = true;
        }
        if (conn.synSeen && conn.synAckSeen && ack) {
            if (conn.state == ConnectionState.NEW)
                conn.state = ConnectionState.ESTABLISHED;
        }
        if (fin)
            conn.finSeen = true;
        if (rst)
            conn.state = ConnectionState.CLOSED;
        if (conn.finSeen && ack)
            conn.state = ConnectionState.CLOSED;
    }

    // ---- Accessors ----

    public ThreadSafeQueue<PacketJob> getInputQueue() {
        return inputQueue;
    }

    public ConnectionTracker getConnectionTracker() {
        return connTracker;
    }

    public int getId() {
        return fpId;
    }

    public boolean isRunning() {
        return running.get();
    }

    public record FPStats(long packetsProcessed, long packetsForwarded, long packetsDropped,
            long connectionsTracked, long sniExtractions, long classificationHits) {
    }

    public FPStats getStats() {
        return new FPStats(packetsProcessed.get(), packetsForwarded.get(), packetsDropped.get(),
                connTracker.getActiveCount(), sniExtractions.get(), classificationHits.get());
    }
}
