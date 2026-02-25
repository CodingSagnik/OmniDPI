package com.packetanalyzer.extractor;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.List;

/**
 * Computes the JA3 TLS client fingerprint from a ClientHello payload.
 *
 * JA3 hashes the following ClientHello fields into a single MD5 fingerprint:
 * TLSVersion, Ciphers, Extensions, EllipticCurves, EllipticCurvePointFormats
 *
 * The same combination of values is produced by the same client application
 * regardless of which server it connects to — allowing client identification
 * without reading the SNI or any payload content.
 *
 * Reference: https://github.com/salesforce/ja3
 */
public class JA3Fingerprinter {

    // GREASE values to skip (RFC 8701) — these are noise, not real values
    private static final int[] GREASE = {
            0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a,
            0x8a8a, 0x9a9a, 0xaaaa, 0xbaba, 0xcaca, 0xdada, 0xeaea, 0xfafa
    };

    /**
     * Result of a JA3 computation.
     *
     * @param rawString  The formatted string before hashing (for debugging)
     * @param hash       The MD5 hex digest — the actual JA3 fingerprint
     * @param clientName Human-readable client name if found in JA3Database, else ""
     */
    public record JA3Result(String rawString, String hash, String clientName) {
    }

    /**
     * Compute the JA3 fingerprint from a TLS ClientHello payload.
     *
     * @param payload Raw packet bytes
     * @param offset  Start of TLS payload
     * @param length  Length of TLS payload
     * @return JA3Result, or null if the payload is not a valid ClientHello
     */
    public static JA3Result compute(byte[] payload, int offset, int length) {
        if (!SNIExtractor.isTLSClientHello(payload, offset, length))
            return null;

        try {
            int pos = offset + 5; // skip TLS record header

            // Skip handshake type (1) + length (3)
            if (pos + 4 > offset + length)
                return null;
            pos += 4;

            // ---- TLS Version (2 bytes) ----
            if (pos + 2 > offset + length)
                return null;
            int tlsVersion = SNIExtractor.readUint16(payload, pos);
            pos += 2;

            // ---- Random (32 bytes) ----
            pos += 32;

            // ---- Session ID ----
            if (pos >= offset + length)
                return null;
            int sessionIdLen = payload[pos] & 0xFF;
            pos += 1 + sessionIdLen;

            // ---- Cipher Suites ----
            if (pos + 2 > offset + length)
                return null;
            int cipherLen = SNIExtractor.readUint16(payload, pos);
            pos += 2;
            List<Integer> ciphers = new ArrayList<>();
            for (int i = 0; i < cipherLen; i += 2) {
                if (pos + 2 > offset + length)
                    break;
                int c = SNIExtractor.readUint16(payload, pos);
                if (!isGrease(c))
                    ciphers.add(c);
                pos += 2;
            }

            // ---- Compression Methods ----
            if (pos >= offset + length)
                return null;
            int comprLen = payload[pos] & 0xFF;
            pos += 1 + comprLen;

            // No extensions → still valid, just empty extension fields
            List<Integer> extensions = new ArrayList<>();
            List<Integer> ellipticCurves = new ArrayList<>();
            List<Integer> pointFormats = new ArrayList<>();

            if (pos + 2 <= offset + length) {
                int extTotal = SNIExtractor.readUint16(payload, pos);
                pos += 2;
                int extEnd = Math.min(pos + extTotal, offset + length);

                while (pos + 4 <= extEnd) {
                    int extType = SNIExtractor.readUint16(payload, pos);
                    int extLen = SNIExtractor.readUint16(payload, pos + 2);
                    pos += 4;

                    if (!isGrease(extType)) {
                        extensions.add(extType);

                        // Extension 0x000a = Supported Groups (Elliptic Curves)
                        if (extType == 0x000a && extLen >= 4) {
                            int listLen = SNIExtractor.readUint16(payload, pos);
                            int curvesEnd = pos + 2 + listLen;
                            int cp = pos + 2;
                            while (cp + 2 <= Math.min(curvesEnd, pos + extLen)) {
                                int curve = SNIExtractor.readUint16(payload, cp);
                                if (!isGrease(curve))
                                    ellipticCurves.add(curve);
                                cp += 2;
                            }
                        }

                        // Extension 0x000b = EC Point Formats
                        if (extType == 0x000b && extLen >= 2) {
                            int fmtLen = payload[pos] & 0xFF;
                            for (int i = 0; i < fmtLen && pos + 1 + i < pos + extLen; i++) {
                                pointFormats.add(payload[pos + 1 + i] & 0xFF);
                            }
                        }
                    }

                    pos += extLen;
                    if (pos > extEnd)
                        break;
                }
            }

            // ---- Build JA3 raw string ----
            String rawString = tlsVersion + "," +
                    joinInts(ciphers) + "," +
                    joinInts(extensions) + "," +
                    joinInts(ellipticCurves) + "," +
                    joinInts(pointFormats);

            // ---- MD5 hash ----
            String hash = md5(rawString);

            // ---- Database lookup ----
            String clientName = JA3Database.lookup(hash).orElse("");

            return new JA3Result(rawString, hash, clientName);

        } catch (Exception e) {
            return null;
        }
    }

    // ---- Helpers ----

    private static boolean isGrease(int value) {
        for (int g : GREASE)
            if (g == value)
                return true;
        return false;
    }

    private static String joinInts(List<Integer> list) {
        if (list.isEmpty())
            return "";
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < list.size(); i++) {
            if (i > 0)
                sb.append('-');
            sb.append(list.get(i));
        }
        return sb.toString();
    }

    private static String md5(String input) {
        try {
            MessageDigest md = MessageDigest.getInstance("MD5");
            byte[] digest = md.digest(input.getBytes());
            StringBuilder sb = new StringBuilder(32);
            for (byte b : digest)
                sb.append(String.format("%02x", b & 0xFF));
            return sb.toString();
        } catch (NoSuchAlgorithmException e) {
            return "00000000000000000000000000000000";
        }
    }
}
