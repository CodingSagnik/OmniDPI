# DPI Engine - Deep Packet Inspection System (Java)

A **Deep Packet Inspection (DPI)** engine that reads network traffic from `.pcap` files, classifies flows by application (YouTube, Netflix, Facebook, etc.) using TLS SNI / HTTP Host / DNS extraction, applies blocking rules, and writes a filtered output `.pcap`. Built entirely in **Java 17** with no external dependencies.

---

## Table of Contents

1. [What is DPI?](#1-what-is-dpi)
2. [Networking Background](#2-networking-background)
3. [Project Overview](#3-project-overview)
4. [New Features (v2.0)](#4-new-features-v20)
5. [File Structure](#5-file-structure)
6. [The Journey of a Packet](#6-the-journey-of-a-packet)
7. [Multi-threaded Pipeline](#7-multi-threaded-pipeline)
8. [Deep Dive: Each Component](#8-deep-dive-each-component)
9. [How SNI Extraction Works](#9-how-sni-extraction-works)
10. [How Blocking Works](#10-how-blocking-works)
11. [Building and Running](#11-building-and-running)
12. [Understanding the Output](#12-understanding-the-output)
13. [Testing with PCAP Files](#13-testing-with-pcap-files)

---

## 1. What is DPI?

**Deep Packet Inspection (DPI)** examines the contents of network packets as they pass through a checkpoint. Unlike simple firewalls that only look at packet headers, DPI looks _inside_ payload bytes.

### Real-World Uses

- **ISPs** — Throttle or block certain applications (e.g., BitTorrent)
- **Enterprises** — Block social media on office networks
- **Parental Controls** — Block inappropriate websites
- **Security** — Detect malware or intrusion attempts

### What This Engine Does

```
User Traffic (PCAP) → [DPI Engine] → Filtered Traffic (PCAP)
                           ↓
                     - Reads every packet (IPv4 + IPv6)
                     - Identifies the app (YouTube, Facebook, etc.)
                     - Detects TLS fingerprint (JA3) and ECH
                     - Blocks based on rules (IP/CIDR / app / domain / port)
                     - Tracks bandwidth per application
                     - Exports flow timelines (CSV / JSON)
                     - Generates a full classification report
```

---

## 2. Networking Background

### The Network Stack

```
┌──────────────────────────────────────────────────────┐
│ Layer 7: Application    │ HTTP, TLS, DNS             │
├──────────────────────────────────────────────────────┤
│ Layer 4: Transport      │ TCP (reliable), UDP (fast) │
├──────────────────────────────────────────────────────┤
│ Layer 3: Network        │ IPv4 + IPv6 (routing)      │
├──────────────────────────────────────────────────────┤
│ Layer 2: Data Link      │ MAC addresses (local LAN)  │
└──────────────────────────────────────────────────────┘
```

### A Packet's Structure

Every network packet is like a **Russian nesting doll** — headers wrapped inside headers:

```
┌──────────────────────────────────────────────────────────┐
│ Ethernet Header (14 bytes)                               │
│ ┌────────────────────────────────────────────────────┐   │
│ │ IP Header (20 bytes IPv4 / 40 bytes IPv6)          │   │
│ │ ┌──────────────────────────────────────────────┐   │   │
│ │ │ TCP Header (20 bytes)                        │   │   │
│ │ │ ┌──────────────────────────────────────────┐ │   │   │
│ │ │ │ Payload — e.g. TLS Client Hello with SNI │ │   │   │
│ │ │ └──────────────────────────────────────────┘ │   │   │
│ │ └──────────────────────────────────────────────┘   │   │
│ └────────────────────────────────────────────────────┘   │
└──────────────────────────────────────────────────────────┘
```

### The Five-Tuple

A **connection (flow)** is uniquely identified by 5 values:

| Field            | Example           | Purpose               |
| ---------------- | ----------------- | --------------------- |
| Source IP        | `192.168.1.100`   | Who is sending        |
| Destination IP   | `142.250.185.206` | Where it's going      |
| Source Port      | `54321`           | Sender's socket       |
| Destination Port | `443`             | Service (443 = HTTPS) |
| Protocol         | `TCP (6)`         | TCP or UDP            |

All packets with the same five-tuple belong to the same connection. The engine tracks each connection in a flow table keyed by this tuple.

### What is SNI?

**Server Name Indication (SNI)** is part of the TLS/HTTPS handshake. When you visit `https://www.youtube.com`:

1. Your browser sends a **Client Hello** message
2. This message includes the domain name **in plaintext** (not encrypted yet!)
3. The server uses it to know which certificate to send

```
TLS Client Hello:
├── Version: TLS 1.2 / 1.3
├── Random: [32 bytes]
├── Cipher Suites: [list]  ← used for JA3 fingerprinting
└── Extensions:
    ├── SNI Extension:
    │   └── Server Name: "www.youtube.com"  ← we extract THIS
    └── ECH Extension (0xfe0d):             ← if present, SNI is encrypted
        └── [encrypted inner ClientHello]
```

**This is the key to DPI**: even though HTTPS is encrypted, the domain name is visible in the very first packet — unless ECH is used.

---

## 3. Project Overview

### Two Entry Points

| Class         | Use Case                                               |
| ------------- | ------------------------------------------------------ |
| `MainWorking` | Single-threaded DPI — simple, easy to follow           |
| `MainDPI`     | Multi-threaded DPI — production-grade, high-throughput |

### Detected Applications

The engine recognises **23 application types** from TLS SNI / HTTP Host domains:

`HTTP` · `HTTPS` · `DNS` · `QUIC` · `Encrypted SNI (ECH)` · `Google` · `YouTube` · `Facebook` · `Instagram` · `WhatsApp` · `Twitter/X` · `Netflix` · `Amazon` · `Microsoft` · `Apple` · `Telegram` · `TikTok` · `Spotify` · `Zoom` · `Discord` · `GitHub` · `Cloudflare`

---

## 4. New Features (v2.0)

### Feature 1 — TLS 1.3 / ECH Detection

**Encrypted Client Hello (ECH)** is a modern TLS 1.3 privacy feature where the real SNI is encrypted inside the ClientHello. Chrome 117+ and Firefox 120+ send ECH to hide the destination domain from network observers.

- **Detector**: `ECHDetector.java` scans for extension type `0xfe0d` in the ClientHello
- **Classification**: ECH flows are classified as `ENCRYPTED_SNI` in reports
- **AppType**: `AppType.ENCRYPTED_SNI` added

```
║ Encrypted SNI (ECH)   1   2.7%                        ║
```

### Feature 2 — JA3 TLS Client Fingerprinting

**JA3** identifies the client application from raw TLS handshake parameters (cipher suites, extension types, elliptic curves) — no SNI or payload content needed. The same browser always produces the same JA3 hash regardless of which server it connects to.

- **Implementation**: `JA3Fingerprinter.java` — parses ClientHello, skips GREASE values, computes MD5
- **Database**: `JA3Database.java` — 30+ known fingerprints (Chrome, Firefox, curl, Cobalt Strike, Trickbot, etc.)
- **Alert**: `⚠ MALWARE JA3 detected` is printed immediately when a known-bad hash is seen
- **Storage**: `ja3Hash` and `ja3Client` fields added to `Connection.java`
- **Report**: JA3 FINGERPRINT SUMMARY section added to classification report

```
╠══════════════════════════════════════════════════════════════╣
║                     JA3 FINGERPRINT SUMMARY                  ║
╠══════════════════════════════════════════════════════════════╣
║  e530b615b7b664ca520b0793078b734b Chrome (latest)           ║
║  51c64c77e60f3980eea90869b68c58a8 curl                      ║
╚══════════════════════════════════════════════════════════════╝
```

### Feature 3 — CIDR / Subnet-based IP Blocking

Previously, `--block-ip` accepted only single IP addresses. Now it accepts full **CIDR subnet notation**:

```bash
--block-ip 192.168.1.0/24    # blocks entire /24 subnet
--block-ip 10.0.0.0/8        # blocks entire /8 range
--block-ip 192.168.1.5       # still works — treated as /32
```

- **New class**: `CidrBlock.java` — stores network address + mask, implements `matches(ip)`
- **Changed**: `RuleManager.java` replaced `Set<Integer>` with `List<CidrBlock>`
- **Backward-compatible**: plain IPs are internally treated as `/32` blocks

### Feature 4 — Real-Time Bandwidth Tracking per App

The engine now tracks **how many bytes were forwarded per application type** across all FP threads.

- **New class**: `BandwidthMonitor.java` — lock-free using `ConcurrentHashMap<AppType, AtomicLong>`
- **Output**: New `BANDWIDTH BY APPLICATION` report section printed after every run

```
╔══════════════════════════════════════════════════════════════╗
║                  BANDWIDTH BY APPLICATION                     ║
╠══════════════════════════════════════════════════════════════╣
║ YouTube              2.41 MB  60.3% ############         ║
║ Netflix            895.00 KB  21.8% ####                  ║
║ DNS                 300.00 B   0.1%                        ║
╚══════════════════════════════════════════════════════════════╝
```

### Feature 5 — Flow Timeline Export (CSV / JSON)

After processing, the engine can export the complete connection table to a file for offline analysis, forensics, or SIEM ingestion.

**CSV columns**: `timestamp, src_ip, dst_ip, src_port, dst_port, protocol, app, sni, ja3_hash, ja3_client, bytes_in, bytes_out, packets_in, packets_out, action`

```bash
--export-csv /path/to/flows.csv
--export-json /path/to/flows.json
```

Sample output:

```csv
timestamp,src_ip,dst_ip,src_port,dst_port,protocol,app,sni,ja3_hash,...,action
2026-02-25T11:15:58Z,192.168.1.100,8.8.8.8,51251,53,UDP,DNS,api.twitter.com,,,BLOCKED
2026-02-25T11:15:58Z,192.168.1.100,142.250.185.206,54552,443,TCP,Google,...,e530b615...,ALLOWED
```

### Feature 6 — IPv6 Support

The parser now handles **IPv6 (EtherType `0x86DD`)** in addition to IPv4:

- Parses the 40-byte fixed IPv6 header (Next Header, Hop Limit, 128-bit src/dst addresses)
- TCP and UDP over IPv6 fully supported
- IPv6 addresses formatted as colon-separated hex groups
- `DPIStats.ipv6Packets` counter added; shown in processing report
- `ParsedPacket.isIpv6` flag available for downstream use

```
║ IPv6 Packets:                    42                          ║
```

> **Note**: IPv6 CIDR blocking (128-bit arithmetic) is out of scope for this version. IPv6 flows are inspected and classified normally.

---

## 5. File Structure

```
Packet_analyzer/
├── pom.xml                              ← Maven build (Java 17)
├── generate_test_pcap.py                ← Python script: generates realistic test PCAPs
├── test_dpi.pcap                        ← Generated test capture (Chrome/Firefox/curl/ECH flows)
├── tls13-rfc8446.pcap                   ← Real Wireshark TLS 1.3 sample capture
└── src/main/java/com/packetanalyzer/
    │
    ├── types/                           ← Core data types
    │   ├── AppType.java                 # Enum: 23 app categories (+ ENCRYPTED_SNI)
    │   ├── ConnectionState.java         # Enum: NEW, ESTABLISHED, CLASSIFIED, BLOCKED, CLOSED
    │   ├── PacketAction.java            # Enum: FORWARD, DROP, INSPECT, LOG_ONLY
    │   ├── FiveTuple.java               # Flow key with consistent hashing
    │   ├── Connection.java              # Per-flow state (SNI, ja3Hash, ja3Client, counters)
    │   ├── PacketJob.java               # Self-contained inter-thread packet container
    │   └── DPIStats.java                # Global AtomicLong counters (+ ipv6Packets)
    │
    ├── pcap/                            ← PCAP file I/O (no 3rd-party lib)
    │   ├── PcapGlobalHeader.java        # 24-byte file header struct
    │   ├── PcapPacketHeader.java        # 16-byte per-packet record header
    │   ├── RawPacket.java               # Header + raw byte array
    │   └── PcapReader.java              # Binary reader with endianness detection
    │
    ├── parser/                          ← Protocol header parsing
    │   ├── ParsedPacket.java            # Layer breakdown (+ isIpv6 flag)
    │   └── PacketParser.java            # Ethernet → IPv4/IPv6 → TCP/UDP dissector
    │
    ├── extractor/                       ← Deep payload inspection
    │   ├── SNIExtractor.java            # TLS Client Hello binary parser
    │   ├── ECHDetector.java             # [NEW] TLS 1.3 ECH extension (0xfe0d) detector
    │   ├── JA3Fingerprinter.java        # [NEW] JA3 hash computation (MD5 of handshake params)
    │   ├── JA3Database.java             # [NEW] 30+ known JA3 fingerprints (browsers + malware)
    │   ├── HTTPHostExtractor.java       # HTTP "Host:" header scanner
    │   ├── DNSExtractor.java            # DNS label-encoded domain parser
    │   └── QUICSNIExtractor.java        # QUIC initial packet scanner
    │
    ├── connection/                      ← Flow tracking
    │   ├── ConnectionTracker.java       # Per-FP hash map with eviction & cleanup
    │   └── GlobalConnectionTable.java   # Aggregated stats + ReadWriteLock reporting
    │
    ├── rules/                           ← Filtering rules
    │   ├── CidrBlock.java               # [NEW] CIDR subnet record with matches(ip)
    │   └── RuleManager.java             # Thread-safe IP(CIDR)/app/domain/port blocking
    │
    ├── export/                          ← Flow export (NEW package)
    │   └── FlowExporter.java            # [NEW] CSV + JSON flow export (15 fields per row)
    │
    ├── engine/                          ← Multi-threaded pipeline
    │   ├── BandwidthMonitor.java        # [NEW] Lock-free per-AppType byte counter
    │   ├── ThreadSafeQueue.java         # Bounded blocking queue (poison-pill shutdown)
    │   ├── LoadBalancer.java            # Single LB thread: hash-routes to FP queues
    │   ├── LBManager.java               # Creates/manages N LB threads
    │   ├── FastPathProcessor.java       # DPI worker: ECH/JA3/SNI + rules + bandwidth
    │   ├── FPManager.java               # Creates/manages N FP threads + reports
    │   └── DPIEngine.java               # Top-level orchestrator: wires everything
    │
    └── main/                            ← Entry points
        ├── Main.java                    # Simple packet viewer
        ├── MainSimple.java              # SNI/HTTP/DNS extraction demo
        ├── MainWorking.java             # Full single-threaded DPI + blocking + report
        └── MainDPI.java                 # Full multi-threaded DPI CLI (all flags)
```

---

## 6. The Journey of a Packet

### Single-threaded mode (`MainWorking`)

```
Read PCAP
    │
    ▼
PacketParser.parse(raw, parsed)
    │  • Ethernet header (MACs, EtherType)
    │  • IPv4 or IPv6 header (src/dst IPs, protocol, TTL/HopLimit)
    │  • TCP/UDP header (ports, flags, seq/ack)
    ▼
Build FiveTuple → look up flow table
    │
    ▼
Payload inspection (first packet of each flow)
    │  Port 443 → ECHDetector        (check for ECH first)
    │           → JA3Fingerprinter   (compute TLS fingerprint)
    │           → SNIExtractor       (extract domain if not ECH)
    │  Port 80  → HTTPHostExtractor  (Host: header)
    │  Port 53  → DNSExtractor       (label-encoded name)
    ▼
AppType.fromSni(sni) → classify flow
    │  "youtube.com" → AppType.YOUTUBE
    │  ECH present   → AppType.ENCRYPTED_SNI
    ▼
RuleManager.shouldBlock(srcIp, dstPort, appType, sni)
    │  Match → DROP  (don't write to output)
    │  No match → FORWARD (write original bytes to output PCAP)
    ▼
BandwidthMonitor.record(appType, bytes)   ← Feature 4
    │
    ▼
Generate report + export flows (CSV/JSON) ← Feature 5
```

---

## 7. Multi-threaded Pipeline

### Architecture

```
                    ┌─────────────────┐
                    │  Reader Thread  │  (reads PCAP, parses headers)
                    └────────┬────────┘
                             │ hash(5-tuple) % num_lbs
               ┌─────────────┴─────────────┐
               ▼                           ▼
     ┌─────────────────┐         ┌─────────────────┐
     │   LB Thread 0   │         │   LB Thread 1   │
     └────────┬────────┘         └────────┬────────┘
              │ hash % fps_per_lb          │ hash % fps_per_lb
        ┌─────┴─────┐               ┌─────┴─────┐
        ▼           ▼               ▼           ▼
   ┌────────┐  ┌────────┐     ┌────────┐  ┌────────┐
   │  FP 0  │  │  FP 1  │     │  FP 2  │  │  FP 3  │
   │ECH/JA3 │  │ECH/JA3 │     │ECH/JA3 │  │ECH/JA3 │
   │SNI/DNS │  │SNI/DNS │     │SNI/DNS │  │SNI/DNS │
   │ Rules  │  │ Rules  │     │ Rules  │  │ Rules  │
   │  BW ↗  │  │  BW ↗  │     │  BW ↗  │  │  BW ↗  │
   └────┬───┘  └────┬───┘     └────┬───┘  └────┬───┘
        └──────┬────┘         └────┴────────────┘
               │  (FORWARD only)
               ▼
       ┌──────────────┐
       │ Output Queue │
       └──────┬───────┘
              ▼
     ┌─────────────────┐
     │  Writer Thread  │  (writes filtered PCAP)
     └─────────────────┘
              ↓ after all threads stop
     FlowExporter (CSV / JSON)   ← Feature 5
     BandwidthMonitor report     ← Feature 4
```

### Why consistent hashing?

The same five-tuple always hashes to the same FP thread. This means each FP owns its connections **exclusively** — no shared flow table, no locks on connection data. A connection's SYN, Client Hello, and data packets all land on the same FP, so SNI/JA3 extracted from packet 3 is stored in the same flow entry that packet 1 created.

---

## 8. Deep Dive: Each Component

### `PacketParser` (updated)

Now handles both **IPv4** (EtherType `0x0800`) and **IPv6** (EtherType `0x86DD`). The IPv6 branch reads the fixed 40-byte header, extracts next-header (protocol), hop limit (TTL equivalent), and 128-bit src/dst addresses via `ipv6ToString()`.

### `ECHDetector` (new)

Walks the ClientHello extension list looking for type `0xfe0d`. If found, `FastPathProcessor` immediately classifies the flow as `ENCRYPTED_SNI` without attempting SNI extraction (the domain is intentionally hidden).

### `JA3Fingerprinter` (new)

Parses the TLS ClientHello to compute a JA3 fingerprint:

```
JA3 = MD5( TLSVersion, Ciphers, Extensions, EllipticCurves, PointFormats )
```

- GREASE values (RFC 8701) are filtered out before hashing
- Result is a 32-character lowercase MD5 hex string
- Stored as `connection.ja3Hash` / `connection.ja3Client`

### `JA3Database` (new)

Static lookup map of 30+ known fingerprints covering:

- **Browsers**: Chrome, Firefox, Safari, Edge, Opera
- **CLI tools**: curl, wget, Python requests, Go net/http
- **Mobile SDKs**: Android OkHttp, iOS NSURLSession
- **Malware**: Cobalt Strike, Trickbot, Dridex, Emotet, Mirai

### `CidrBlock` (new)

Immutable record with `networkAddress` and `mask` (in engine's little-endian layout). `matches(ip)` performs `(ip & mask) == networkAddress`. Parsed from strings like `"10.0.0.0/8"` or `"192.168.1.5"` (auto-appended `/32`).

### `BandwidthMonitor` (new)

Lock-free byte counter using `ConcurrentHashMap<AppType, AtomicLong>`. Called from multiple FP threads simultaneously without synchronization. `getSummary()` returns a snapshot sorted by bytes descending with auto-formatted sizes (B / KB / MB / GB).

### `FlowExporter` (new)

Static utility with `exportCsv()` and `exportJson()` methods. Writes 15 fields per flow including timestamp, 5-tuple, app classification, SNI, JA3 hash, byte/packet counters, and BLOCKED/ALLOWED verdict. No external libraries.

### `RuleManager` (updated)

Replaced `Set<Integer> blockedIps` with `List<CidrBlock> blockedCidrs`. The `isIpBlocked(ip)` method now iterates the CIDR list performing subnet matches. All other rule sets (app, domain, port) are unchanged.

### `SNIExtractor`

Parses the binary TLS handshake to find extension type `0x0000` (SNI). Exposes `isTLSClientHello()` and `readUint16()` as package-visible helpers used by `ECHDetector` and `JA3Fingerprinter`.

---

## 9. How SNI Extraction Works

```
TLS Client Hello bytes:

Byte 0:     0x16  (Content Type = Handshake)
Bytes 1-2:  0x0303 (TLS version)
Bytes 3-4:  Record length
Byte 5:     0x01  (Handshake Type = Client Hello)
Bytes 6-8:  Handshake length
Bytes 9-10: Client version
Bytes 11-42: Random (32 bytes)
Byte 43:    Session ID length (N)
... session ID (N bytes) ...
... cipher suites (2 + M bytes) ... ← JA3 reads cipher suites HERE
... compression (1 + K bytes) ...
Bytes X-X+1: Extensions total length
  For each extension:
    [type: 2 bytes][len: 2 bytes][data: len bytes]
  ECH extension (type = 0xfe0d):  ← ECHDetector checks HERE
    [encrypted ClientHello inner]
  SNI extension (type = 0x0000):  ← SNIExtractor reads HERE
    [list_len: 2][sni_type: 1][sni_len: 2][hostname: sni_len bytes]
  Supported Groups (type = 0x000a): ← JA3 reads elliptic curves HERE
  EC Point Formats (type = 0x000b): ← JA3 reads point formats HERE
```

```java
// Detection order in FastPathProcessor.tryExtractSNI():

// Step 1: Compute JA3 fingerprint (on every ClientHello)
JA3Fingerprinter.JA3Result ja3 = JA3Fingerprinter.compute(payload, offset, len);

// Step 2: Check for ECH — if present, SNI is hidden
if (ECHDetector.detect(payload, offset, len)) {
    classify(conn, AppType.ENCRYPTED_SNI, "");
    return;
}

// Step 3: Extract standard SNI
Optional<String> sni = SNIExtractor.extract(payload, offset, len);
if (sni.isPresent()) {
    classify(conn, AppType.fromSni(sni.get()), sni.get());
}
```

---

## 10. How Blocking Works

```java
// RuleManager.shouldBlock() checks in priority order:
// 1. IP/CIDR  →  2. Port  →  3. App  →  4. Domain

Optional<BlockReason> reason = ruleManager.shouldBlock(
    srcIp,   // uint32 packed int — checked against List<CidrBlock>
    dstPort,
    appType, // detected AppType enum (can be ENCRYPTED_SNI)
    sni      // domain string (may be empty)
);

if (reason.isPresent()) {
    // connection.state = BLOCKED
    // action = PacketAction.DROP
    // all future packets of this flow are fast-path dropped
}
```

### CIDR Subnet Matching

```
Rule: 192.168.1.0/24   mask: 0xFFFFFF00

192.168.1.100  → 192.168.1.100 & 0xFFFFFF00 = 192.168.1.0  ✓ BLOCKED
192.168.1.50   → 192.168.1.50  & 0xFFFFFF00 = 192.168.1.0  ✓ BLOCKED
10.0.0.1       → 10.0.0.1      & 0xFFFFFF00 = 10.0.0.0     ✗ allowed
```

### Wildcard domain matching

`*.example.com` matches any subdomain of `example.com`, as well as `example.com` itself:

```
"www.facebook.com"     matches "*.facebook.com" → BLOCKED
    "facebook.com"     matches "*.facebook.com" → BLOCKED
"notfacebook.com"                               → allowed
```

---

## 11. Building and Running

### Prerequisites

- **Java 17+** — verify with `java -version`
- **Maven 3.6+** — verify with `mvn -version`

### Compile

```bash
mvn compile
```

### Command Format

Every entry point follows the same argument structure:

```
<MainClass>   <input.pcap>   <output.pcap>   [optional flags...]
```

| Position | Value                             | Required? |
| -------- | --------------------------------- | --------- |
| 1        | Input PCAP file                   | Yes       |
| 2        | Output PCAP file (filtered)       | Yes       |
| 3+       | Any combination of optional flags | No        |

**The input file is the only functionally meaningful difference between different test runs.** All optional flags (`--block-*`, `--export-csv`, `--export-json`, `--lbs`, `--fps`) are interchangeable and work with any input PCAP:

```bash
# These commands are equivalent in structure — only the input differs:

# With your generated test file:
mvn -q exec:java -Dexec.mainClass="com.packetanalyzer.main.MainDPI" \
  "-Dexec.args=test_dpi.pcap /tmp/out.pcap --lbs 2 --fps 2 --export-json /tmp/flows.json"

# With the real Wireshark TLS 1.3 sample:
mvn -q exec:java -Dexec.mainClass="com.packetanalyzer.main.MainDPI" \
  "-Dexec.args=tls13-rfc8446.pcap /tmp/out.pcap --lbs 2 --fps 2 --export-json /tmp/flows.json"

# With your own captured traffic:
mvn -q exec:java -Dexec.mainClass="com.packetanalyzer.main.MainDPI" \
  "-Dexec.args=my_capture.pcap /tmp/out.pcap --lbs 2 --fps 2 --export-csv /tmp/flows.csv"
```

> `--export-csv` and `--export-json` are interchangeable — use either or both together on any PCAP file.

Prints a detailed human-readable summary of each packet:

```bash
mvn exec:java -Dexec.mainClass="com.packetanalyzer.main.Main" \
  -Dexec.args="output.pcap 10"
```

### Run: SNI Demo (Single-threaded)

Shows detected SNI / HTTP Host / DNS names per packet:

```bash
mvn exec:java -Dexec.mainClass="com.packetanalyzer.main.MainSimple" \
  -Dexec.args="test_dpi.pcap"
```

### Run: Full Single-threaded DPI (`MainWorking`)

```bash
mvn exec:java -Dexec.mainClass="com.packetanalyzer.main.MainWorking" \
  "-Dexec.args=test_dpi.pcap /tmp/out.pcap --block-app YouTube --block-domain facebook.com"
```

| Flag                   | Description                                         |
| ---------------------- | --------------------------------------------------- |
| `--block-ip <cidr>`    | Block IP or subnet — e.g. `10.0.0.0/8` or `1.2.3.4` |
| `--block-app <name>`   | Block by app name — e.g. `YouTube`, `Netflix`       |
| `--block-domain <dom>` | Block exact domain or `*.wildcard`                  |
| `--block-port <port>`  | Block destination port                              |
| `--export-csv <file>`  | Export all flows to CSV after processing            |
| `--export-json <file>` | Export all flows to JSON after processing           |

### Run: Full Multi-threaded DPI (`MainDPI`)

```bash
mvn exec:java -Dexec.mainClass="com.packetanalyzer.main.MainDPI" \
  "-Dexec.args=test_dpi.pcap /tmp/out_blocked.pcap \
   --block-app YouTube \
   --block-ip 192.168.1.0/24 \
   --block-domain *.facebook.com \
   --export-csv /tmp/flows.csv \
   --export-json /tmp/flows.json \
   --lbs 2 \
   --fps 2"
```

All `MainWorking` flags plus:

| Flag                  | Description                                  |
| --------------------- | -------------------------------------------- |
| `--lbs <n>`           | Number of load-balancer threads (default: 2) |
| `--fps <n>`           | FastPath threads per LB (default: 2)         |
| `--rules <file>`      | Load blocking rules from a saved file        |
| `--save-rules <file>` | Save blocking rules to file after run        |
| `--verbose`           | Enable verbose output                        |

---

## 12. Understanding the Output

### Full DPI Report

```
╔══════════════════════════════════════════════════════════════╗
║                     PROCESSING REPORT                         ║
╠══════════════════════════════════════════════════════════════╣
║ Total Packets In:                78                          ║
║ Total Bytes:                   8344                          ║
║ TCP Packets:                     78                          ║
║ UDP Packets:                      0                          ║
║ IPv6 Packets:                     0                          ║  ← Feature 6
╠══════════════════════════════════════════════════════════════╣
║ Forwarded:                       78                          ║
║ Dropped:                          0                          ║
║ Active Connections:               37                         ║
╠══════════════════════════════════════════════════════════════╣
║ BLOCKING RULES                                               ║
║   IPs:                            1   (CIDR rules)          ║
║   Apps:                           1                         ║
╚══════════════════════════════════════════════════════════════╝

╔══════════════════════════════════════════════════════════════╗
║                 APPLICATION CLASSIFICATION REPORT             ║
╠══════════════════════════════════════════════════════════════╣
║ Google                 1   2.7%                             ║
║ YouTube                1   2.7%                             ║
║ Encrypted SNI (ECH)    1   2.7%                             ║  ← Feature 1
╠══════════════════════════════════════════════════════════════╣
║                     JA3 FINGERPRINT SUMMARY                  ║  ← Feature 2
╠══════════════════════════════════════════════════════════════╣
║  e530b615b7b664ca520b0793078b734b Chrome (latest)           ║
║  51c64c77e60f3980eea90869b68c58a8 curl                      ║
╚══════════════════════════════════════════════════════════════╝

╔══════════════════════════════════════════════════════════════╗
║                  BANDWIDTH BY APPLICATION                     ║  ← Feature 4
╠══════════════════════════════════════════════════════════════╣
║ YouTube              2.41 MB  60.3% ############             ║
║ DNS                   300 B   0.1%                           ║
╚══════════════════════════════════════════════════════════════╝

Output written to: /tmp/out.pcap
[FlowExporter] CSV written: /tmp/flows.csv (37 flows)   ← Feature 5
[FlowExporter] JSON written: /tmp/flows.json (37 flows) ← Feature 5
```

---

## 13. Testing with PCAP Files

### Option A: Generate a synthetic test PCAP (no setup needed)

The included Python script generates a realistic test capture with **Chrome, Firefox, curl, Cobalt Strike, and ECH flows**:

```bash
python3 generate_test_pcap.py
```

This creates `test_dpi.pcap` with:

- 6 Chrome-style TLS flows → JA3 fingerprints computed
- 3 Firefox-style TLS flows → distinct JA3 hash
- 2 curl TLS flows → minimal extension set
- 1 Cobalt Strike-style flow → possible malware alert
- 1 ECH flow → classified as `ENCRYPTED_SNI`
- HTTP, DNS flows, and traffic from a /24-blocked subnet

```bash
mvn -q exec:java -Dexec.mainClass="com.packetanalyzer.main.MainDPI" \
  "-Dexec.args=test_dpi.pcap /tmp/out.pcap \
   --block-ip 192.168.1.0/24 \
   --block-app YouTube \
   --export-csv /tmp/flows.csv \
   --export-json /tmp/flows.json \
   --lbs 2 --fps 2"
```

### Option B: Use a real Wireshark TLS 1.3 sample

Download the official Wireshark test capture (real TLS 1.3 handshakes):

```bash
wget "https://gitlab.com/wireshark/wireshark/-/raw/master/test/captures/tls13-rfc8446.pcap" \
  -O tls13-rfc8446.pcap
```

```bash
mvn -q exec:java -Dexec.mainClass="com.packetanalyzer.main.MainDPI" \
  "-Dexec.args=tls13-rfc8446.pcap /tmp/tls13_out.pcap \
   --export-csv /tmp/tls13_flows.csv \
   --lbs 2 --fps 2"
```

### Option C: Capture your own live traffic

```bash
# Capture 60 seconds of your own traffic (requires sudo)
sudo tcpdump -i wlan0 -w ~/my_traffic.pcap port 443 &
# ... browse some websites ...
sudo killall tcpdump

mvn -q exec:java -Dexec.mainClass="com.packetanalyzer.main.MainDPI" \
  "-Dexec.args=$HOME/my_traffic.pcap /tmp/out.pcap --lbs 2 --fps 2 --export-json /tmp/flows.json"
```

On real browser traffic you will see:

- **Real JA3 hashes** with `Chrome (latest)` / `Firefox (latest)` labels
- **ECH flows** if Chrome 117+ connects to Cloudflare or Google
- **Bandwidth breakdown** by actual app usage
