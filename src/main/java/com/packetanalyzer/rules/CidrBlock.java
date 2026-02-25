package com.packetanalyzer.rules;

/**
 * Represents a CIDR IP block, e.g. 192.168.1.0/24 or a plain IP (treated as
 * /32).
 *
 * IP integers use the same little-endian octet layout as the rest of the engine
 * (octet[0] in bits 0-7, octet[1] in bits 8-15, ...).
 *
 * Matching: (candidateIp & mask) == networkAddress
 */
public record CidrBlock(int networkAddress, int mask, String cidrString) {

    /**
     * Parse a CIDR string ("10.0.0.0/8") or plain IP ("192.168.1.5" treated as
     * /32).
     *
     * @throws IllegalArgumentException if the string is malformed
     */
    public static CidrBlock parse(String cidr) {
        if (cidr == null || cidr.isBlank())
            throw new IllegalArgumentException("Empty CIDR string");

        cidr = cidr.trim();

        if (!cidr.contains("/")) {
            // Plain IP — treat as /32
            int ip = parseIpInt(cidr);
            return new CidrBlock(ip, 0xFFFFFFFF, cidr + "/32");
        }

        String[] parts = cidr.split("/", 2);
        int ip = parseIpInt(parts[0].trim());
        int prefixLen = Integer.parseInt(parts[1].trim());

        if (prefixLen < 0 || prefixLen > 32)
            throw new IllegalArgumentException("Prefix length out of range: " + prefixLen);

        int mask = prefixLen == 0 ? 0 : (0xFFFFFFFF << (32 - prefixLen));

        // Convert mask from big-endian (standard) to little-endian (engine layout)
        mask = Integer.reverseBytes(mask);

        // Network address = IP & mask (zero out host bits)
        int networkAddress = ip & mask;

        return new CidrBlock(networkAddress, mask, cidr);
    }

    /**
     * Returns true if the given IP (engine little-endian layout) falls within this
     * block.
     */
    public boolean matches(int ip) {
        return (ip & mask) == networkAddress;
    }

    @Override
    public String toString() {
        return cidrString;
    }

    // ---- Helpers ----

    /**
     * Parse dotted-decimal IP string to engine int layout (little-endian octets).
     * Same logic as RuleManager.parseIp() and PacketParser.parseIpToInt().
     */
    private static int parseIpInt(String ip) {
        String[] octs = ip.split("\\.");
        if (octs.length != 4)
            throw new IllegalArgumentException("Invalid IP: " + ip);
        int result = 0;
        for (int i = 0; i < 4; i++)
            result |= (Integer.parseInt(octs[i].trim()) << (i * 8));
        return result;
    }
}
