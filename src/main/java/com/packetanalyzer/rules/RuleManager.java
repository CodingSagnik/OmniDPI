package com.packetanalyzer.rules;

import com.packetanalyzer.types.AppType;

import java.io.*;
import java.util.*;
import java.util.concurrent.locks.ReadWriteLock;
import java.util.concurrent.locks.ReentrantReadWriteLock;

/**
 * Thread-safe filtering rule engine.
 * Mirrors the C++ RuleManager class exactly.
 *
 * Four independent rule sets, each protected by its own ReadWriteLock
 * (equivalent to C++ std::shared_mutex):
 * - IP blocking (exact source IP match)
 * - App blocking (exact AppType match)
 * - Domain blocking (exact or wildcard *.example.com)
 * - Port blocking (exact destination port match)
 */
public class RuleManager {

    // ---- IP / CIDR blocking ----
    private final ReadWriteLock ipLock = new ReentrantReadWriteLock();
    private final List<CidrBlock> blockedCidrs = new ArrayList<>();

    // ---- App blocking ----
    private final ReadWriteLock appLock = new ReentrantReadWriteLock();
    private final Set<AppType> blockedApps = new HashSet<>();

    // ---- Domain blocking ----
    private final ReadWriteLock domainLock = new ReentrantReadWriteLock();
    private final Set<String> blockedDomains = new HashSet<>();
    private final List<String> domainPatterns = new ArrayList<>(); // wildcard patterns

    // ---- Port blocking ----
    private final ReadWriteLock portLock = new ReentrantReadWriteLock();
    private final Set<Integer> blockedPorts = new HashSet<>();

    // ===== IP / CIDR =====

    /**
     * Block an IP address or CIDR subnet.
     * Accepts both plain IPs ("192.168.1.5" → treated as /32)
     * and CIDR notation ("10.0.0.0/8").
     */
    public void blockIp(String cidrOrIp) {
        CidrBlock block = CidrBlock.parse(cidrOrIp);
        ipLock.writeLock().lock();
        try {
            blockedCidrs.add(block);
        } finally {
            ipLock.writeLock().unlock();
        }
        System.out.println("[RuleManager] Blocked: " + block);
    }

    /** Block a single IP address by its packed-int representation. */
    public void blockIp(int ip) {
        blockIp(ipToString(ip));
    }

    public void unblockIp(int ip) {
        String ipStr = ipToString(ip) + "/32";
        unblockIp(ipStr);
    }

    public void unblockIp(String cidrOrIp) {
        // Normalise: add /32 if no prefix given
        String key = cidrOrIp.contains("/") ? cidrOrIp : cidrOrIp + "/32";
        ipLock.writeLock().lock();
        try {
            blockedCidrs.removeIf(b -> b.toString().equals(key)
                    || b.toString().equals(cidrOrIp));
        } finally {
            ipLock.writeLock().unlock();
        }
        System.out.println("[RuleManager] Unblocked: " + cidrOrIp);
    }

    public boolean isIpBlocked(int ip) {
        ipLock.readLock().lock();
        try {
            for (CidrBlock block : blockedCidrs)
                if (block.matches(ip))
                    return true;
            return false;
        } finally {
            ipLock.readLock().unlock();
        }
    }

    public List<String> getBlockedIps() {
        ipLock.readLock().lock();
        try {
            List<String> list = new ArrayList<>();
            for (CidrBlock b : blockedCidrs)
                list.add(b.toString());
            return list;
        } finally {
            ipLock.readLock().unlock();
        }
    }

    // ===== App =====

    public void blockApp(AppType app) {
        appLock.writeLock().lock();
        try {
            blockedApps.add(app);
        } finally {
            appLock.writeLock().unlock();
        }
        System.out.println("[RuleManager] Blocked app: " + app.toDisplayString());
    }

    public void unblockApp(AppType app) {
        appLock.writeLock().lock();
        try {
            blockedApps.remove(app);
        } finally {
            appLock.writeLock().unlock();
        }
        System.out.println("[RuleManager] Unblocked app: " + app.toDisplayString());
    }

    public boolean isAppBlocked(AppType app) {
        appLock.readLock().lock();
        try {
            return blockedApps.contains(app);
        } finally {
            appLock.readLock().unlock();
        }
    }

    /** Block app by display name (e.g., "YouTube"). */
    public void blockAppByName(String name) {
        for (AppType a : AppType.values()) {
            if (a.toDisplayString().equalsIgnoreCase(name)) {
                blockApp(a);
                return;
            }
        }
        System.err.println("[RuleManager] Unknown app: " + name);
    }

    public void unblockAppByName(String name) {
        for (AppType a : AppType.values()) {
            if (a.toDisplayString().equalsIgnoreCase(name)) {
                unblockApp(a);
                return;
            }
        }
    }

    // ===== Domain =====

    public void blockDomain(String domain) {
        domainLock.writeLock().lock();
        try {
            if (domain.contains("*"))
                domainPatterns.add(domain);
            else
                blockedDomains.add(domain);
        } finally {
            domainLock.writeLock().unlock();
        }
        System.out.println("[RuleManager] Blocked domain: " + domain);
    }

    public void unblockDomain(String domain) {
        domainLock.writeLock().lock();
        try {
            if (domain.contains("*"))
                domainPatterns.remove(domain);
            else
                blockedDomains.remove(domain);
        } finally {
            domainLock.writeLock().unlock();
        }
        System.out.println("[RuleManager] Unblocked domain: " + domain);
    }

    public boolean isDomainBlocked(String domain) {
        if (domain == null || domain.isEmpty())
            return false;
        String lower = domain.toLowerCase();
        domainLock.readLock().lock();
        try {
            if (blockedDomains.contains(lower))
                return true;
            for (String pattern : domainPatterns) {
                if (domainMatchesPattern(lower, pattern.toLowerCase()))
                    return true;
            }
            return false;
        } finally {
            domainLock.readLock().unlock();
        }
    }

    public List<String> getBlockedDomains() {
        domainLock.readLock().lock();
        try {
            List<String> list = new ArrayList<>(blockedDomains);
            list.addAll(domainPatterns);
            return list;
        } finally {
            domainLock.readLock().unlock();
        }
    }

    // ===== Port =====

    public void blockPort(int port) {
        portLock.writeLock().lock();
        try {
            blockedPorts.add(port);
        } finally {
            portLock.writeLock().unlock();
        }
        System.out.println("[RuleManager] Blocked port: " + port);
    }

    public void unblockPort(int port) {
        portLock.writeLock().lock();
        try {
            blockedPorts.remove(port);
        } finally {
            portLock.writeLock().unlock();
        }
    }

    public boolean isPortBlocked(int port) {
        portLock.readLock().lock();
        try {
            return blockedPorts.contains(port);
        } finally {
            portLock.readLock().unlock();
        }
    }

    // ===== Combined check =====

    public enum BlockType {
        IP, APP, DOMAIN, PORT
    }

    public record BlockReason(BlockType type, String detail) {
    }

    /**
     * Check whether a packet should be blocked based on all rules.
     * Priority: IP → Port → App → Domain (same order as C++ shouldBlock()).
     */
    public Optional<BlockReason> shouldBlock(int srcIp, int dstPort, AppType app, String domain) {
        if (isIpBlocked(srcIp))
            return Optional.of(new BlockReason(BlockType.IP, ipToString(srcIp)));
        if (isPortBlocked(dstPort))
            return Optional.of(new BlockReason(BlockType.PORT, String.valueOf(dstPort)));
        if (isAppBlocked(app))
            return Optional.of(new BlockReason(BlockType.APP, app.toDisplayString()));
        if (domain != null && !domain.isEmpty() && isDomainBlocked(domain))
            return Optional.of(new BlockReason(BlockType.DOMAIN, domain));
        return Optional.empty();
    }

    // ===== Persistence =====

    public boolean saveRules(String filename) {
        try (PrintWriter pw = new PrintWriter(new FileWriter(filename))) {
            pw.println("[BLOCKED_IPS]");
            for (String ip : getBlockedIps())
                pw.println(ip);
            pw.println("\n[BLOCKED_APPS]");
            appLock.readLock().lock();
            try {
                for (AppType a : blockedApps)
                    pw.println(a.toDisplayString());
            } finally {
                appLock.readLock().unlock();
            }
            pw.println("\n[BLOCKED_DOMAINS]");
            for (String d : getBlockedDomains())
                pw.println(d);
            pw.println("\n[BLOCKED_PORTS]");
            portLock.readLock().lock();
            try {
                for (int p : blockedPorts)
                    pw.println(p);
            } finally {
                portLock.readLock().unlock();
            }
            System.out.println("[RuleManager] Rules saved to: " + filename);
            return true;
        } catch (IOException e) {
            System.err.println("[RuleManager] Failed to save rules: " + e.getMessage());
            return false;
        }
    }

    public boolean loadRules(String filename) {
        try (BufferedReader br = new BufferedReader(new FileReader(filename))) {
            String line, section = "";
            while ((line = br.readLine()) != null) {
                line = line.trim();
                if (line.isEmpty())
                    continue;
                if (line.startsWith("[")) {
                    section = line;
                    continue;
                }
                switch (section) {
                    case "[BLOCKED_IPS]" -> blockIp(line);
                    case "[BLOCKED_APPS]" -> blockAppByName(line);
                    case "[BLOCKED_DOMAINS]" -> blockDomain(line);
                    case "[BLOCKED_PORTS]" -> blockPort(Integer.parseInt(line));
                }
            }
            System.out.println("[RuleManager] Rules loaded from: " + filename);
            return true;
        } catch (IOException e) {
            System.err.println("[RuleManager] Failed to load rules: " + e.getMessage());
            return false;
        }
    }

    public void clearAll() {
        ipLock.writeLock().lock();
        try {
            blockedCidrs.clear();
        } finally {
            ipLock.writeLock().unlock();
        }
        appLock.writeLock().lock();
        try {
            blockedApps.clear();
        } finally {
            appLock.writeLock().unlock();
        }
        domainLock.writeLock().lock();
        try {
            blockedDomains.clear();
            domainPatterns.clear();
        } finally {
            domainLock.writeLock().unlock();
        }
        portLock.writeLock().lock();
        try {
            blockedPorts.clear();
        } finally {
            portLock.writeLock().unlock();
        }
        System.out.println("[RuleManager] All rules cleared");
    }

    public RuleStats getStats() {
        return new RuleStats(blockedCidrs.size(), blockedApps.size(),
                blockedDomains.size() + domainPatterns.size(), blockedPorts.size());
    }

    public record RuleStats(int blockedIps, int blockedApps, int blockedDomains, int blockedPorts) {
    }

    // ===== Helpers =====

    /** Dotted-decimal → packed int (same byte layout as C++ parseIP). */
    public static int parseIp(String ip) {
        String[] parts = ip.split("\\.");
        if (parts.length != 4)
            return 0;
        int result = 0;
        for (int i = 0; i < 4; i++) {
            result |= (Integer.parseInt(parts[i].trim()) << (i * 8));
        }
        return result;
    }

    /** Packed int → dotted decimal. */
    public static String ipToString(int ip) {
        return (ip & 0xFF) + "." + ((ip >> 8) & 0xFF) + "." +
                ((ip >> 16) & 0xFF) + "." + ((ip >> 24) & 0xFF);
    }

    /**
     * Wildcard pattern matching: *.example.com matches any subdomain of
     * example.com.
     */
    private static boolean domainMatchesPattern(String domain, String pattern) {
        if (pattern.length() >= 2 && pattern.startsWith("*.")) {
            String suffix = pattern.substring(1); // ".example.com"
            if (domain.endsWith(suffix))
                return true;
            if (domain.equals(pattern.substring(2)))
                return true; // bare domain
        }
        return false;
    }
}
