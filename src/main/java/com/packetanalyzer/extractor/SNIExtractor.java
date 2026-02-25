package com.packetanalyzer.extractor;

import java.util.Optional;

/**
 * Extracts the Server Name Indication (SNI) from a TLS Client Hello.
 * Mirrors the C++ SNIExtractor class exactly — same byte-level parsing steps.
 *
 * TLS Client Hello structure:
 * Record: [0x16][version(2)][length(2)]
 * Handshake:
 * [0x01][length(3)][version(2)][random(32)][session_id][ciphers][compression]
 * Extensions:[total_len(2)] → iterate: [type(2)][len(2)][data]
 * SNI ext: type=0x0000 → [list_len(2)][sni_type(1)=0x00][sni_len(2)][hostname]
 */
public class SNIExtractor {

    private static final int CONTENT_TYPE_HANDSHAKE = 0x16;
    private static final int HANDSHAKE_CLIENT_HELLO = 0x01;
    private static final int EXTENSION_SNI = 0x0000;
    private static final int SNI_TYPE_HOSTNAME = 0x00;

    /**
     * Returns the SNI hostname if this payload is a valid TLS Client Hello, else
     * empty.
     */
    public static Optional<String> extract(byte[] payload, int offset, int length) {
        if (!isTLSClientHello(payload, offset, length))
            return Optional.empty();

        int pos = offset + 5; // skip TLS record header

        // Skip handshake type (1) and handshake length (3)
        if (pos + 4 > offset + length)
            return Optional.empty();
        pos += 4; // type(1) + length(3)

        // Client version (2)
        pos += 2;
        // Random (32)
        pos += 32;

        // Session ID
        if (pos >= offset + length)
            return Optional.empty();
        int sessionIdLen = payload[pos] & 0xFF;
        pos += 1 + sessionIdLen;

        // Cipher suites
        if (pos + 2 > offset + length)
            return Optional.empty();
        int cipherLen = readUint16(payload, pos);
        pos += 2 + cipherLen;

        // Compression methods
        if (pos >= offset + length)
            return Optional.empty();
        int comprLen = payload[pos] & 0xFF;
        pos += 1 + comprLen;

        // Extensions
        if (pos + 2 > offset + length)
            return Optional.empty();
        int extTotal = readUint16(payload, pos);
        pos += 2;
        int extEnd = Math.min(pos + extTotal, offset + length);

        // Iterate extensions
        while (pos + 4 <= extEnd) {
            int extType = readUint16(payload, pos);
            int extLen = readUint16(payload, pos + 2);
            pos += 4;
            if (pos + extLen > extEnd)
                break;

            if (extType == EXTENSION_SNI) {
                if (extLen < 5)
                    break;
                // SNI list length (2), SNI type (1), SNI length (2), hostname
                int sniType = payload[pos + 2] & 0xFF;
                if (sniType != SNI_TYPE_HOSTNAME)
                    break;
                int sniLen = readUint16(payload, pos + 3);
                if (sniLen > extLen - 5)
                    break;
                return Optional.of(new String(payload, pos + 5, sniLen));
            }
            pos += extLen;
        }
        return Optional.empty();
    }

    /** Convenience overload using a whole byte array. */
    public static Optional<String> extract(byte[] payload, int length) {
        return extract(payload, 0, length);
    }

    /** Check if the payload starts with a valid TLS Client Hello header. */
    public static boolean isTLSClientHello(byte[] payload, int offset, int length) {
        if (length < 9)
            return false;
        if ((payload[offset] & 0xFF) != CONTENT_TYPE_HANDSHAKE)
            return false;
        int version = readUint16(payload, offset + 1);
        if (version < 0x0300 || version > 0x0304)
            return false;
        int recordLen = readUint16(payload, offset + 3);
        if (recordLen > length - 5)
            return false;
        if ((payload[offset + 5] & 0xFF) != HANDSHAKE_CLIENT_HELLO)
            return false;
        return true;
    }

    static int readUint16(byte[] data, int pos) {
        return ((data[pos] & 0xFF) << 8) | (data[pos + 1] & 0xFF);
    }
}
