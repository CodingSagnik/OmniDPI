package com.packetanalyzer.extractor;

import java.util.Optional;

/**
 * Extracts the queried domain name from a DNS query packet.
 * Mirrors the C++ DNSExtractor class.
 */
public class DNSExtractor {

    /** True if this is a DNS query (QR bit = 0) with at least one question. */
    public static boolean isDNSQuery(byte[] payload, int offset, int length) {
        if (length < 12)
            return false;
        // Byte 2: flags high byte. Bit 7 (0x80) = QR: 0 = query
        if ((payload[offset + 2] & 0x80) != 0)
            return false; // This is a response
        // QDCOUNT (bytes 4-5)
        int qdCount = ((payload[offset + 4] & 0xFF) << 8) | (payload[offset + 5] & 0xFF);
        return qdCount > 0;
    }

    /**
     * Extract the domain name from the DNS question section.
     * DNS domain names use length-prefixed label encoding.
     */
    public static Optional<String> extractQuery(byte[] payload, int offset, int length) {
        if (!isDNSQuery(payload, offset, length))
            return Optional.empty();

        // DNS question starts at byte 12
        int pos = offset + 12;
        StringBuilder domain = new StringBuilder();

        while (pos < offset + length) {
            int labelLen = payload[pos] & 0xFF;
            if (labelLen == 0)
                break; // End of domain
            if (labelLen > 63)
                break; // Compression pointer or invalid

            pos++;
            if (pos + labelLen > offset + length)
                break;

            if (domain.length() > 0)
                domain.append('.');
            domain.append(new String(payload, pos, labelLen));
            pos += labelLen;
        }

        return domain.length() == 0 ? Optional.empty() : Optional.of(domain.toString());
    }

    /** Convenience overload. */
    public static Optional<String> extractQuery(byte[] payload, int length) {
        return extractQuery(payload, 0, length);
    }
}
