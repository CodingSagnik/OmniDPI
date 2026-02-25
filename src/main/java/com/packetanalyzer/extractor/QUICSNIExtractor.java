package com.packetanalyzer.extractor;

import java.util.Optional;

/**
 * Simplified QUIC initial packet SNI extractor.
 * Mirrors the C++ QUICSNIExtractor class.
 *
 * QUIC Initial packets carry the TLS Client Hello inside CRYPTO frames.
 * Rather than fully parsing QUIC framing, we do a pattern scan for
 * the TLS handshake type byte and then delegate to SNIExtractor.
 */
public class QUICSNIExtractor {

    /** True if the payload looks like a QUIC Initial packet (long-header form). */
    public static boolean isQUICInitial(byte[] payload, int offset, int length) {
        if (length < 5)
            return false;
        // Long header form: first byte bit 7 = 1
        return (payload[offset] & 0x80) != 0;
    }

    /**
     * Attempt to locate a TLS Client Hello within a QUIC Initial packet
     * by scanning for the Client Hello handshake type (0x01) and delegating
     * to SNIExtractor.
     */
    public static Optional<String> extract(byte[] payload, int offset, int length) {
        if (!isQUICInitial(payload, offset, length))
            return Optional.empty();

        // Scan for TLS Client Hello handshake type byte
        for (int i = offset; i + 50 < offset + length; i++) {
            if ((payload[i] & 0xFF) == 0x01) {
                // Try to pass the preceding 5 bytes as the TLS record header
                int start = Math.max(offset, i - 5);
                int remaining = offset + length - start;
                Optional<String> result = SNIExtractor.extract(payload, start, remaining);
                if (result.isPresent())
                    return result;
            }
        }
        return Optional.empty();
    }

    /** Convenience overload. */
    public static Optional<String> extract(byte[] payload, int length) {
        return extract(payload, 0, length);
    }
}
