package com.packetanalyzer.extractor;

import java.util.Optional;

/**
 * Extracts the HTTP "Host:" header value from an unencrypted HTTP request
 * payload.
 * Mirrors the C++ HTTPHostExtractor class.
 */
public class HTTPHostExtractor {

    /** Returns true if the payload starts with a known HTTP method. */
    public static boolean isHTTPRequest(byte[] payload, int offset, int length) {
        if (length < 4)
            return false;
        String start = new String(payload, offset, 4);
        return start.equals("GET ") || start.equals("POST") ||
                start.equals("PUT ") || start.equals("HEAD") ||
                start.equals("DELE") || start.equals("PATC") ||
                start.equals("OPTI");
    }

    /**
     * Extract the Host header value from an HTTP request payload.
     * Strips any port suffix (e.g., ":80").
     */
    public static Optional<String> extract(byte[] payload, int offset, int length) {
        if (!isHTTPRequest(payload, offset, length))
            return Optional.empty();

        // Linear scan for "Host:" (case-insensitive)
        for (int i = offset; i + 6 < offset + length; i++) {
            if (matchesHostHeader(payload, i)) {
                // Skip "Host:" and optional whitespace
                int start = i + 5;
                while (start < offset + length &&
                        (payload[start] == ' ' || payload[start] == '\t')) {
                    start++;
                }
                // Find end of line
                int end = start;
                while (end < offset + length &&
                        payload[end] != '\r' && payload[end] != '\n') {
                    end++;
                }
                if (end > start) {
                    String host = new String(payload, start, end - start);
                    // Strip port
                    int colonPos = host.indexOf(':');
                    if (colonPos >= 0)
                        host = host.substring(0, colonPos);
                    return Optional.of(host.trim());
                }
            }
        }
        return Optional.empty();
    }

    /** Convenience overload. */
    public static Optional<String> extract(byte[] payload, int length) {
        return extract(payload, 0, length);
    }

    /** Case-insensitive match for "host:" starting at pos. */
    private static boolean matchesHostHeader(byte[] data, int pos) {
        return (data[pos] == 'H' || data[pos] == 'h') &&
                (data[pos + 1] == 'o' || data[pos + 1] == 'O') &&
                (data[pos + 2] == 's' || data[pos + 2] == 'S') &&
                (data[pos + 3] == 't' || data[pos + 3] == 'T') &&
                (data[pos + 4] == ':');
    }
}
