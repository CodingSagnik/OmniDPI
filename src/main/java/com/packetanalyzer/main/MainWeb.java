package com.packetanalyzer.main;

import com.packetanalyzer.web.WebServer;

/**
 * Entry point for the DPI Engine Web Dashboard.
 *
 * Usage:
 * mvn exec:java -Dexec.mainClass="com.packetanalyzer.main.MainWeb"
 * mvn exec:java -Dexec.mainClass="com.packetanalyzer.main.MainWeb"
 * "-Dexec.args=--port 9090"
 */
public class MainWeb {

    public static void main(String[] args) throws Exception {
        int port = 8080;
        for (int i = 0; i < args.length - 1; i++) {
            if ("--port".equals(args[i])) {
                try {
                    port = Integer.parseInt(args[i + 1]);
                } catch (NumberFormatException ignored) {
                }
            }
        }
        WebServer server = new WebServer(port);
        server.start();

        // Keep the JVM alive until Ctrl+C
        Runtime.getRuntime().addShutdownHook(new Thread(() -> System.out.println("\n[WebServer] Shutting down.")));
        Thread.currentThread().join();
    }
}
