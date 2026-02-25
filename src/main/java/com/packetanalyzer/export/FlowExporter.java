package com.packetanalyzer.export;

import com.packetanalyzer.rules.RuleManager;
import com.packetanalyzer.types.Connection;
import com.packetanalyzer.types.ConnectionState;

import java.io.*;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.List;

/**
 * Exports all tracked flows (connections) to CSV or JSON after processing.
 *
 * CSV columns:
 * timestamp, src_ip, dst_ip, src_port, dst_port, protocol,
 * app, sni, ja3_hash, ja3_client, bytes_in, bytes_out, packets_in, packets_out,
 * action
 *
 * JSON: array of objects with the same fields.
 *
 * No external libraries — hand-built formatters only.
 */
public class FlowExporter {

    private static final DateTimeFormatter TS_FMT = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss'Z'")
            .withZone(ZoneOffset.UTC);

    private static final String CSV_HEADER = "timestamp,src_ip,dst_ip,src_port,dst_port,protocol," +
            "app,sni,ja3_hash,ja3_client,bytes_in,bytes_out,packets_in,packets_out,action";

    /**
     * Export all connections to a CSV file.
     *
     * @param connections List of connections from all FP trackers
     * @param path        File path to write to
     * @return true on success
     */
    public static boolean exportCsv(List<Connection> connections, String path) {
        try (PrintWriter pw = new PrintWriter(new FileWriter(path))) {
            pw.println(CSV_HEADER);
            for (Connection c : connections) {
                pw.printf("%s,%s,%s,%d,%d,%s,%s,%s,%s,%s,%d,%d,%d,%d,%s%n",
                        formatTs(c.firstSeen),
                        formatIp(c.tuple.srcIp),
                        formatIp(c.tuple.dstIp),
                        c.tuple.srcPort & 0xFFFF,
                        c.tuple.dstPort & 0xFFFF,
                        c.tuple.protocol == 6 ? "TCP" : "UDP",
                        csvEscape(c.appType.toDisplayString()),
                        csvEscape(c.sni),
                        csvEscape(c.ja3Hash),
                        csvEscape(c.ja3Client),
                        c.bytesIn,
                        c.bytesOut,
                        c.packetsIn,
                        c.packetsOut,
                        c.state == ConnectionState.BLOCKED ? "BLOCKED" : "ALLOWED");
            }
            System.out.println("[FlowExporter] CSV written: " + path + " (" + connections.size() + " flows)");
            return true;
        } catch (IOException e) {
            System.err.println("[FlowExporter] CSV error: " + e.getMessage());
            return false;
        }
    }

    /**
     * Export all connections to a JSON file.
     *
     * @param connections List of connections from all FP trackers
     * @param path        File path to write to
     * @return true on success
     */
    public static boolean exportJson(List<Connection> connections, String path) {
        try (PrintWriter pw = new PrintWriter(new FileWriter(path))) {
            pw.println("[");
            for (int i = 0; i < connections.size(); i++) {
                Connection c = connections.get(i);
                pw.print("  {");
                pw.print("\"timestamp\":\"" + formatTs(c.firstSeen) + "\",");
                pw.print("\"src_ip\":\"" + formatIp(c.tuple.srcIp) + "\",");
                pw.print("\"dst_ip\":\"" + formatIp(c.tuple.dstIp) + "\",");
                pw.print("\"src_port\":" + (c.tuple.srcPort & 0xFFFF) + ",");
                pw.print("\"dst_port\":" + (c.tuple.dstPort & 0xFFFF) + ",");
                pw.print("\"protocol\":\"" + (c.tuple.protocol == 6 ? "TCP" : "UDP") + "\",");
                pw.print("\"app\":\"" + jsonEscape(c.appType.toDisplayString()) + "\",");
                pw.print("\"sni\":\"" + jsonEscape(c.sni) + "\",");
                pw.print("\"ja3_hash\":\"" + jsonEscape(c.ja3Hash) + "\",");
                pw.print("\"ja3_client\":\"" + jsonEscape(c.ja3Client) + "\",");
                pw.print("\"bytes_in\":" + c.bytesIn + ",");
                pw.print("\"bytes_out\":" + c.bytesOut + ",");
                pw.print("\"packets_in\":" + c.packetsIn + ",");
                pw.print("\"packets_out\":" + c.packetsOut + ",");
                pw.print("\"action\":\"" + (c.state == ConnectionState.BLOCKED ? "BLOCKED" : "ALLOWED") + "\"");
                pw.print("}");
                if (i < connections.size() - 1)
                    pw.print(",");
                pw.println();
            }
            pw.println("]");
            System.out.println("[FlowExporter] JSON written: " + path + " (" + connections.size() + " flows)");
            return true;
        } catch (IOException e) {
            System.err.println("[FlowExporter] JSON error: " + e.getMessage());
            return false;
        }
    }

    // ---- Helpers ----

    private static String formatTs(Instant instant) {
        if (instant == null)
            return "";
        return TS_FMT.format(instant);
    }

    /** Convert packed-int IP (little-endian) to dotted decimal. */
    private static String formatIp(int ip) {
        return RuleManager.ipToString(ip);
    }

    private static String csvEscape(String s) {
        if (s == null)
            return "";
        if (s.contains(",") || s.contains("\"") || s.contains("\n"))
            return "\"" + s.replace("\"", "\"\"") + "\"";
        return s;
    }

    private static String jsonEscape(String s) {
        if (s == null)
            return "";
        return s.replace("\\", "\\\\")
                .replace("\"", "\\\"")
                .replace("\n", "\\n")
                .replace("\r", "\\r")
                .replace("\t", "\\t");
    }
}
