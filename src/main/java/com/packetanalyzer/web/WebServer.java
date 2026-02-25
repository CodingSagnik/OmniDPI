package com.packetanalyzer.web;

import com.packetanalyzer.engine.BandwidthMonitor;
import com.packetanalyzer.engine.DPIEngine;
import com.packetanalyzer.types.Connection;
import com.packetanalyzer.types.ConnectionState;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.*;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;
import java.util.concurrent.Executors;

/**
 * Embedded HTTP server that exposes the DPI Engine as a web dashboard.
 *
 * Routes:
 * GET / → serve HTML dashboard
 * POST /api/analyze → upload .pcap, run DPIEngine, return JSON
 * GET /api/rules → current rules as JSON
 * POST /api/rules → add a rule { type, value }
 * DELETE /api/rules → remove a rule { type, value }
 * GET /api/download?type=csv → download last CSV export
 * GET /api/download?type=json→ download last JSON export
 */
public class WebServer {

    private final int port;
    private HttpServer server;

    // Shared rule state across requests
    private final List<String> blockedIps = new ArrayList<>();
    private final List<String> blockedApps = new ArrayList<>();
    private final List<String> blockedDomains = new ArrayList<>();
    private final List<Integer> blockedPorts = new ArrayList<>();

    // Last processing result
    private volatile DPIEngine.WebResult lastResult = null;
    private volatile boolean processing = false;
    private volatile RulesSnapshot lastRulesSnapshot = null;

    /** Snapshot of rules that were active at last analysis time. */
    record RulesSnapshot(List<String> ips, List<String> apps, List<String> domains, List<Integer> ports) {
        int total() {
            return ips.size() + apps.size() + domains.size() + ports.size();
        }
    }

    // Paths to last CSV/JSON exports
    private Path lastCsvPath = null;
    private Path lastJsonPath = null;

    public WebServer(int port) {
        this.port = port;
    }

    public void start() throws IOException {
        server = HttpServer.create(new InetSocketAddress(port), 0);
        server.createContext("/", this::route);
        server.setExecutor(Executors.newCachedThreadPool());
        server.start();
        System.out.println("╔══════════════════════════════════════════════════════════════╗");
        System.out.println("║            DPI Engine Web Dashboard started                   ║");
        System.out.println("╠══════════════════════════════════════════════════════════════╣");
        System.out.printf("║  Open: http://localhost:%-37d║%n", port);
        System.out.println("║  Press Ctrl+C to stop                                        ║");
        System.out.println("╚══════════════════════════════════════════════════════════════╝");
    }

    // ── Router ─────────────────────────────────────────────────────────────

    private void route(HttpExchange ex) throws IOException {
        String path = ex.getRequestURI().getPath();
        String method = ex.getRequestMethod();
        try {
            if ("GET".equals(method) && "/".equals(path)) {
                serveHtml(ex);
            } else if ("POST".equals(method) && "/api/analyze".equals(path)) {
                handleAnalyze(ex);
            } else if ("/api/rules".equals(path)) {
                handleRules(ex, method);
            } else if ("GET".equals(method) && "/api/download".equals(path)) {
                handleDownload(ex);
            } else {
                respond(ex, 404, "{\"error\":\"Not found\"}");
            }
        } catch (Exception e) {
            respond(ex, 500, "{\"error\":\"" + jsonEsc(e.getMessage()) + "\"}");
        }
    }

    // ── GET / ──────────────────────────────────────────────────────────────

    private void serveHtml(HttpExchange ex) throws IOException {
        byte[] body = DashboardHtml.HTML.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "text/html; charset=UTF-8");
        ex.sendResponseHeaders(200, body.length);
        try (OutputStream os = ex.getResponseBody()) {
            os.write(body);
        }
    }

    // ── POST /api/analyze ─────────────────────────────────────────────────

    private void handleAnalyze(HttpExchange ex) throws IOException {
        if (processing) {
            respond(ex, 429, "{\"error\":\"Already processing — please wait\"}");
            return;
        }
        processing = true;
        try {
            String ct = ex.getRequestHeaders().getFirst("Content-Type");
            if (ct == null || !ct.contains("multipart/form-data")) {
                respond(ex, 400, "{\"error\":\"Expected multipart/form-data\"}");
                return;
            }
            String boundary = extractBoundary(ct);
            if (boundary == null) {
                respond(ex, 400, "{\"error\":\"Missing boundary\"}");
                return;
            }

            byte[] body = ex.getRequestBody().readAllBytes();
            byte[] pcapBytes = extractMultipartFile(body, boundary);
            if (pcapBytes == null || pcapBytes.length == 0) {
                respond(ex, 400, "{\"error\":\"No PCAP data received\"}");
                return;
            }

            // Save temp files
            Path tmpIn = Files.createTempFile("dpi_in_", ".pcap");
            Path tmpOut = Files.createTempFile("dpi_out_", ".pcap");
            lastCsvPath = Files.createTempFile("dpi_flows_", ".csv");
            lastJsonPath = Files.createTempFile("dpi_flows_", ".json");
            Files.write(tmpIn, pcapBytes);

            // Build engine config + apply current rules
            DPIEngine.Config cfg = new DPIEngine.Config();
            cfg.numLoadBalancers = 2;
            cfg.fpsPerLb = 2;
            cfg.exportCsvPath = lastCsvPath.toString();
            cfg.exportJsonPath = lastJsonPath.toString();

            DPIEngine engine = new DPIEngine(cfg);
            blockedIps.forEach(engine::blockIp);
            blockedApps.forEach(engine::blockAppByName);
            blockedDomains.forEach(engine::blockDomain);
            blockedPorts.forEach(engine::blockPort);

            // Log active rules so the user can verify in the terminal
            int ruleCount = blockedIps.size() + blockedApps.size() + blockedDomains.size() + blockedPorts.size();
            System.out.printf("[WebServer] Analyze: %d rule(s) active — IPs:%d  Apps:%d  Domains:%d  Ports:%d%n",
                    ruleCount, blockedIps.size(), blockedApps.size(), blockedDomains.size(), blockedPorts.size());

            engine.processFile(tmpIn.toString(), tmpOut.toString());
            lastResult = engine.getWebResult();
            lastRulesSnapshot = new RulesSnapshot(
                    new ArrayList<>(blockedIps), new ArrayList<>(blockedApps),
                    new ArrayList<>(blockedDomains), new ArrayList<>(blockedPorts));

            tmpIn.toFile().delete();
            tmpOut.toFile().delete();

            respond(ex, 200, toJson(lastResult, lastRulesSnapshot));
        } finally {
            processing = false;
        }
    }

    // ── /api/rules ────────────────────────────────────────────────────────

    private synchronized void handleRules(HttpExchange ex, String method) throws IOException {
        if ("GET".equals(method)) {
            respond(ex, 200, rulesJson());
            return;
        }
        byte[] rawBody = ex.getRequestBody().readAllBytes();
        String bodyStr = new String(rawBody, StandardCharsets.UTF_8).trim();
        // Simple JSON extraction: {"type":"ip","value":"192.168.1.0/24"}
        String type = jsonGet(bodyStr, "type");
        String value = jsonGet(bodyStr, "value");

        if ("POST".equals(method)) {
            if (type == null || value == null) {
                respond(ex, 400, "{\"ok\":false,\"error\":\"Missing type/value\"}");
                return;
            }
            switch (type) {
                case "ip" -> blockedIps.add(value);
                case "app" -> blockedApps.add(value);
                case "domain" -> blockedDomains.add(value);
                case "port" -> {
                    try {
                        blockedPorts.add(Integer.parseInt(value));
                    } catch (NumberFormatException ignored) {
                    }
                }
                default -> {
                    respond(ex, 400, "{\"ok\":false,\"error\":\"Unknown type\"}");
                    return;
                }
            }
            respond(ex, 200, "{\"ok\":true}");
        } else if ("DELETE".equals(method)) {
            if (type == null && value == null) {
                // Clear all
                blockedIps.clear();
                blockedApps.clear();
                blockedDomains.clear();
                blockedPorts.clear();
                respond(ex, 200, "{\"ok\":true}");
            } else if (type != null && value != null) {
                switch (type) {
                    case "ip" -> blockedIps.remove(value);
                    case "app" -> blockedApps.remove(value);
                    case "domain" -> blockedDomains.remove(value);
                    case "port" -> {
                        try {
                            blockedPorts.remove(Integer.valueOf(value));
                        } catch (NumberFormatException ignored) {
                        }
                    }
                }
                respond(ex, 200, "{\"ok\":true}");
            } else {
                respond(ex, 400, "{\"ok\":false}");
            }
        } else {
            respond(ex, 405, "{\"error\":\"Method not allowed\"}");
        }
    }

    // ── GET /api/download ─────────────────────────────────────────────────

    private void handleDownload(HttpExchange ex) throws IOException {
        String query = ex.getRequestURI().getQuery();
        String type = query != null && query.startsWith("type=") ? query.substring(5) : "csv";
        Path target = "json".equals(type) ? lastJsonPath : lastCsvPath;
        if (target == null || !target.toFile().exists()) {
            respond(ex, 404, "No export available — run an analysis first");
            return;
        }
        byte[] data = Files.readAllBytes(target);
        String ct = "json".equals(type) ? "application/json" : "text/csv";
        String fname = "json".equals(type) ? "flows.json" : "flows.csv";
        ex.getResponseHeaders().set("Content-Type", ct);
        ex.getResponseHeaders().set("Content-Disposition", "attachment; filename=" + fname);
        ex.sendResponseHeaders(200, data.length);
        try (OutputStream os = ex.getResponseBody()) {
            os.write(data);
        }
    }

    // ── JSON builders ─────────────────────────────────────────────────────

    private String toJson(DPIEngine.WebResult r, RulesSnapshot rs) {
        StringBuilder sb = new StringBuilder("{");
        sb.append("\"stats\":{")
                .append("\"totalPackets\":").append(r.totalPackets()).append(",")
                .append("\"totalBytes\":").append(r.totalBytes()).append(",")
                .append("\"tcpPackets\":").append(r.tcpPackets()).append(",")
                .append("\"udpPackets\":").append(r.udpPackets()).append(",")
                .append("\"ipv6Packets\":").append(r.ipv6Packets()).append(",")
                .append("\"forwarded\":").append(r.forwarded()).append(",")
                .append("\"dropped\":").append(r.dropped()).append(",")
                .append("\"connections\":").append(r.connections()).append(",")
                .append("\"processingMs\":").append(r.processingMs())
                .append("},");

        // Active rules snapshot (what was actually enforced)
        sb.append("\"activeRules\":{")
                .append("\"total\":").append(rs == null ? 0 : rs.total()).append(",")
                .append("\"ip\":").append(listToJson(rs == null ? List.of() : rs.ips())).append(",")
                .append("\"app\":").append(listToJson(rs == null ? List.of() : rs.apps())).append(",")
                .append("\"domain\":").append(listToJson(rs == null ? List.of() : rs.domains())).append(",")
                .append("\"port\":[");
        if (rs != null) {
            List<Integer> ports = rs.ports();
            for (int i = 0; i < ports.size(); i++) {
                if (i > 0)
                    sb.append(",");
                sb.append(ports.get(i));
            }
        }
        sb.append("]},");

        // App distribution
        sb.append("\"appDistribution\":[");
        long distTotal = r.appDistribution().values().stream().mapToLong(Long::longValue).sum();
        boolean first = true;
        for (Map.Entry<String, Long> e : r.appDistribution().entrySet()) {
            if (!first)
                sb.append(",");
            first = false;
            double pct = distTotal > 0 ? 100.0 * e.getValue() / distTotal : 0;
            sb.append("{\"app\":\"").append(jsonEsc(e.getKey())).append("\",")
                    .append("\"count\":").append(e.getValue()).append(",")
                    .append("\"pct\":").append(String.format("%.1f", pct)).append("}");
        }
        sb.append("],");

        // Bandwidth
        sb.append("\"bandwidth\":[");
        first = true;
        for (BandwidthMonitor.AppBandwidth bw : r.bandwidth()) {
            if (!first)
                sb.append(",");
            first = false;
            sb.append("{\"app\":\"").append(jsonEsc(bw.appType().toDisplayString())).append("\",")
                    .append("\"bytes\":").append(bw.bytes()).append(",")
                    .append("\"formatted\":\"").append(bw.formattedBytes()).append("\",")
                    .append("\"pct\":").append(String.format("%.1f", bw.percent())).append("}");
        }
        sb.append("],");

        // JA3
        sb.append("\"ja3\":[");
        first = true;
        for (Map.Entry<String, String> e : r.ja3Map().entrySet()) {
            if (!first)
                sb.append(",");
            first = false;
            boolean malware = com.packetanalyzer.extractor.JA3Database.isMalware(e.getKey());
            sb.append("{\"hash\":\"").append(jsonEsc(e.getKey())).append("\",")
                    .append("\"client\":\"").append(jsonEsc(e.getValue())).append("\",")
                    .append("\"isMalware\":").append(malware).append("}");
        }
        sb.append("],");

        // Flows
        sb.append("\"flows\":[");
        first = true;
        int idx = 1;
        for (Connection c : r.flows()) {
            if (!first)
                sb.append(",");
            first = false;
            boolean blocked = (c.state == ConnectionState.BLOCKED);
            sb.append("{")
                    .append("\"id\":").append(idx++).append(",")
                    .append("\"srcIp\":\"").append(intToIp(c.tuple.srcIp)).append("\",")
                    .append("\"srcPort\":").append(c.tuple.srcPort & 0xFFFF).append(",")
                    .append("\"dstIp\":\"").append(intToIp(c.tuple.dstIp)).append("\",")
                    .append("\"dstPort\":").append(c.tuple.dstPort & 0xFFFF).append(",")
                    .append("\"protocol\":\"").append(c.tuple.protocol == 6 ? "TCP" : "UDP").append("\",")
                    .append("\"app\":\"").append(jsonEsc(c.appType.toDisplayString())).append("\",")
                    .append("\"sni\":\"").append(jsonEsc(c.sni)).append("\",")
                    .append("\"ja3\":\"").append(jsonEsc(c.ja3Hash)).append("\",")
                    .append("\"ja3Client\":\"").append(jsonEsc(c.ja3Client)).append("\",")
                    .append("\"bytesIn\":").append(c.bytesIn).append(",")
                    .append("\"bytesOut\":").append(c.bytesOut).append(",")
                    .append("\"action\":\"").append(blocked ? "BLOCKED" : "ALLOWED").append("\"")
                    .append("}");
        }
        sb.append("]}");
        return sb.toString();
    }

    private String rulesJson() {
        StringBuilder sb = new StringBuilder("{");
        sb.append("\"ip\":").append(listToJson(blockedIps)).append(",");
        sb.append("\"app\":").append(listToJson(blockedApps)).append(",");
        sb.append("\"domain\":").append(listToJson(blockedDomains)).append(",");
        sb.append("\"port\":[");
        for (int i = 0; i < blockedPorts.size(); i++) {
            if (i > 0)
                sb.append(",");
            sb.append(blockedPorts.get(i));
        }
        sb.append("]}");
        return sb.toString();
    }

    private String listToJson(List<String> list) {
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < list.size(); i++) {
            if (i > 0)
                sb.append(",");
            sb.append("\"").append(jsonEsc(list.get(i))).append("\"");
        }
        return sb.append("]").toString();
    }

    // ── Helpers ───────────────────────────────────────────────────────────

    private void respond(HttpExchange ex, int code, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "application/json; charset=UTF-8");
        ex.getResponseHeaders().set("Access-Control-Allow-Origin", "*");
        ex.sendResponseHeaders(code, bytes.length);
        try (OutputStream os = ex.getResponseBody()) {
            os.write(bytes);
        }
    }

    private static String extractBoundary(String contentType) {
        for (String part : contentType.split(";")) {
            part = part.trim();
            if (part.startsWith("boundary="))
                return part.substring("boundary=".length()).trim();
        }
        return null;
    }

    private static byte[] extractMultipartFile(byte[] body, String boundary) {
        byte[] boundaryBytes = ("--" + boundary).getBytes(StandardCharsets.UTF_8);
        // Find first boundary
        int start = indexOf(body, boundaryBytes, 0);
        if (start < 0)
            return null;
        // Skip past the boundary line
        start = indexOf(body, new byte[] { '\r', '\n', '\r', '\n' }, start);
        if (start < 0)
            return null;
        start += 4; // skip \r\n\r\n header separator
        // Find closing boundary
        byte[] closingBoundary = ("\r\n--" + boundary).getBytes(StandardCharsets.UTF_8);
        int end = indexOf(body, closingBoundary, start);
        if (end < 0)
            end = body.length;
        if (end <= start)
            return null;
        return Arrays.copyOfRange(body, start, end);
    }

    private static int indexOf(byte[] haystack, byte[] needle, int from) {
        outer: for (int i = from; i <= haystack.length - needle.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (haystack[i + j] != needle[j])
                    continue outer;
            }
            return i;
        }
        return -1;
    }

    /** Minimal JSON string value extractor for {"type":"...","value":"..."} */
    private static String jsonGet(String json, String key) {
        String search = "\"" + key + "\":\"";
        int i = json.indexOf(search);
        if (i < 0)
            return null;
        i += search.length();
        int j = json.indexOf('"', i);
        if (j < 0)
            return null;
        return json.substring(i, j);
    }

    private static String jsonEsc(String s) {
        if (s == null)
            return "";
        return s.replace("\\", "\\\\").replace("\"", "\\\"")
                .replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t");
    }

    /** Convert a packed int IPv4 address to dotted-decimal notation. */
    private static String intToIp(int ip) {
        return ((ip >>> 24) & 0xFF) + "." + ((ip >>> 16) & 0xFF) + "."
                + ((ip >>> 8) & 0xFF) + "." + (ip & 0xFF);
    }
}
