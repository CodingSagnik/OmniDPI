package com.packetanalyzer.extractor;

/**
 * Detects TLS 1.3 Encrypted Client Hello (ECH).
 *
 * When a ClientHello contains extension type 0xfe0d, the real SNI has been
 * encrypted inside the ECH payload. Modern Chrome / Firefox use this to hide
 * the destination domain even from Deep Packet Inspection.
 *
 * Detection strategy:
 * 1. Confirm this is a TLS ClientHello (same check as SNIExtractor).
 * 2. Walk the extension list looking for type 0xfe0d.
 * 3. If found → the flow is ECH-protected; classify as ENCRYPTED_SNI.
 *
 * Reference: RFC draft-ietf-tls-esni (ECH extension type = 0xfe0d)
 */
public class ECHDetector {

    /** TLS extension type for Encrypted Client Hello (ECH). */
    public static final int EXTENSION_ECH = 0xfe0d;

    /**
     * Returns true if the payload contains a TLS ClientHello with an ECH extension.
     *
     * @param payload Raw packet byte array
     * @param offset  Start of the TLS payload within the array
     * @param length  Number of bytes to examine
     */
    public static boolean detect(byte[] payload, int offset, int length) {
        // Reuse SNIExtractor's ClientHello validation
        if (!SNIExtractor.isTLSClientHello(payload, offset, length))
            return false;

        int pos = offset + 5; // skip TLS record header (content type + version + length)

        // Skip handshake type (1) + handshake length (3)
        if (pos + 4 > offset + length)
            return false;
        pos += 4;

        // Client version (2) + Random (32)
        pos += 34;

        // Session ID length + session ID bytes
        if (pos >= offset + length)
            return false;
        int sessionIdLen = payload[pos] & 0xFF;
        pos += 1 + sessionIdLen;

        // Cipher suites length + cipher suite bytes
        if (pos + 2 > offset + length)
            return false;
        int cipherLen = SNIExtractor.readUint16(payload, pos);
        pos += 2 + cipherLen;

        // Compression methods length + bytes
        if (pos >= offset + length)
            return false;
        int comprLen = payload[pos] & 0xFF;
        pos += 1 + comprLen;

        // Extensions total length
        if (pos + 2 > offset + length)
            return false;
        int extTotal = SNIExtractor.readUint16(payload, pos);
        pos += 2;
        int extEnd = Math.min(pos + extTotal, offset + length);

        // Walk extensions looking for ECH (0xfe0d)
        while (pos + 4 <= extEnd) {
            int extType = SNIExtractor.readUint16(payload, pos);
            int extLen = SNIExtractor.readUint16(payload, pos + 2);
            pos += 4;

            if (extType == EXTENSION_ECH) {
                // Found the ECH extension — SNI is encrypted
                return true;
            }

            pos += extLen;
            if (pos > extEnd)
                break;
        }

        return false;
    }
}
