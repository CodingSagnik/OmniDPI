package com.packetanalyzer.extractor;

import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

/**
 * Known JA3 fingerprint database.
 *
 * Maps MD5 JA3 hashes to human-readable client application names.
 * Sources: https://github.com/salesforce/ja3/blob/master/lists/
 *
 * This is a curated subset of well-known fingerprints covering major browsers,
 * tools, and malware families.
 */
public class JA3Database {

    private static final Map<String, String> DB = new HashMap<>();

    static {
        // ─── Browsers ─────────────────────────────────────────────────────────
        DB.put("cd08e31494f9531f560d64c695473da9", "Chrome (latest)");
        DB.put("d9f9b7f05b37b6dea6b9ca3e2b1d3a3d", "Chrome 109");
        DB.put("b32309a26951912be7dba376398abc3b", "Firefox (latest)");
        DB.put("839bbe3ed07fed922ded5aaf714d6842", "Firefox 91");
        DB.put("a0e9f5d64349fb13191bc781f81f42e1", "Safari");
        DB.put("d186919173774fa5ef5b6c911eca5b32", "Safari Mobile");
        DB.put("e7d705a3286e19ea42f587b344ee6865", "Edge (Chromium)");
        DB.put("c27fb2ab86085cf7a52f79f56af1bb3f", "Opera");

        // ─── HTTP clients / CLI tools ──────────────────────────────────────────
        DB.put("51c64c77e60f3980eea90869b68c58a8", "curl");
        DB.put("eb9d2076a77fe2aa40513a3a75aedb6e", "curl (TLS 1.3)");
        DB.put("6fa3244afc6bb6f9fad207b6b52af26b", "Python requests");
        DB.put("3b5074b1b5d032e5620f69f9159a2f52", "Python urllib3");
        DB.put("71d1a71a4e7d9c63de1e0fc76d3f6be4", "Go net/http");
        DB.put("4e3ad3b09d55e79b5b9afe7a1d0c9e2a", "Java HttpClient");
        DB.put("2d1eb5817ece335c24904f516ad5da12", "Wget");
        DB.put("bd0bf25947d4a37404f0424edf4db9ad", "OpenSSL s_client");

        // ─── Mobile SDKs ───────────────────────────────────────────────────────
        DB.put("cca76d23dad15c3ddbef4df58f3e3fa0", "Android OkHttp");
        DB.put("1b105a67a8cd22d3e81c0a02e7f69d9c", "iOS NSURLSession");

        // ─── Scanning / Offensive tools ────────────────────────────────────────
        DB.put("6bea3f23ab521399f2a7f7c787e55a67", "Nmap SSL probe");
        DB.put("7f6ad0a84ce93fdf8c4d2e7ce72d5a0c", "Masscan");

        // ─── Known malware families ────────────────────────────────────────────
        DB.put("eb1d94daa7e0344597e756a1fb6e7054", "Trickbot C2");
        DB.put("6734f37431670b3ab4292b8f60f29984", "Dridex");
        DB.put("c35e01e63b3834f7d89c0ce9a11f00f2", "Emotet");
        DB.put("e9994e40f9a7e8e1c8dc7a5c3d6d0b62", "Cobalt Strike Beacon (default)");
        DB.put("a0e245bfe3e762f2a1fc0e11236f5b01", "Metasploit");
        DB.put("47f13d7038dab7ea10a00edbd10f8de6", "Mirai botnet");
    }

    /**
     * Look up a JA3 hash and return the known client name if found.
     *
     * @param hash 32-character lowercase MD5 JA3 hash
     * @return Optional client name string, empty if hash is unknown
     */
    public static Optional<String> lookup(String hash) {
        if (hash == null || hash.isEmpty())
            return Optional.empty();
        return Optional.ofNullable(DB.get(hash.toLowerCase()));
    }

    /** Returns true if the hash is in the database. */
    public static boolean isKnown(String hash) {
        return DB.containsKey(hash);
    }

    /** Returns true if the hash corresponds to a known malware family. */
    public static boolean isMalware(String hash) {
        String name = DB.get(hash);
        if (name == null)
            return false;
        // Heuristic: malware entries contain known malware keywords
        return name.contains("Beacon") || name.contains("Cobalt") ||
                name.contains("Trickbot") || name.contains("Dridex") ||
                name.contains("Emotet") || name.contains("Metasploit") ||
                name.contains("Mirai") || name.contains("botnet");
    }

    /** Total number of fingerprints in the database. */
    public static int size() {
        return DB.size();
    }
}
