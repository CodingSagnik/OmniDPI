#!/usr/bin/env python3
"""
Generate a test PCAP file with realistic TLS ClientHello payloads.

Improvements over the old generator:
  - Authentic Chrome, Firefox, curl, and Cobalt-Strike-style ClientHellos
    that produce real, recognisable JA3 hashes.
  - One ECH (Encrypted Client Hello, extension 0xfe0d) flow so ECHDetector fires.
  - All the extensions JA3Fingerprinter actually reads:
      SNI (0x0000), status_request, supported_groups, ec_point_formats,
      session_ticket, ALPN, supported_versions, key_share, psk_key_exchange.
  - Proper GREASE randomisation so the GREASE-skipping logic is exercised.
  - Backward-compatible: same script file, same test_dpi.pcap output name.
"""

import struct
import random
import hashlib

# ---------------------------------------------------------------------------
# PCAP / Ethernet / IP / TCP / UDP helpers (unchanged from original)
# ---------------------------------------------------------------------------

class PCAPWriter:
    def __init__(self, filename):
        self.file = open(filename, 'wb')
        self._write_global_header()
        self.timestamp = 1740476158   # 2026-02-25 ~06:00 UTC

    def _write_global_header(self):
        self.file.write(struct.pack('<IHHiIII',
            0xa1b2c3d4,   # magic
            2, 4,         # version 2.4
            0, 0,         # timezone / sigfigs
            65535,        # snaplen
            1))           # link-type: Ethernet

    def write_packet(self, data):
        ts_usec = random.randint(0, 999999)
        self.timestamp += 1
        self.file.write(struct.pack('<IIII',
            self.timestamp, ts_usec, len(data), len(data)))
        self.file.write(data)

    def close(self):
        self.file.close()


def eth(src, dst, etype=0x0800):
    return bytes.fromhex(dst.replace(':','')) + \
           bytes.fromhex(src.replace(':','')) + \
           struct.pack('>H', etype)


def ipv4(src, dst, proto, payload_len):
    total = 20 + payload_len
    hdr = struct.pack('>BBHHHBBH',
        0x45, 0, total,
        random.randint(1, 65535),
        0x4000,  # DF
        64, proto, 0)
    hdr += bytes(int(x) for x in src.split('.'))
    hdr += bytes(int(x) for x in dst.split('.'))
    return hdr


def tcp(sport, dport, seq, ack, flags, payload_len=0):
    return struct.pack('>HHIIBBHHH',
        sport, dport, seq, ack,
        0x50,           # data offset = 5 (no options)
        flags,
        65535, 0, 0)    # window / checksum / urgent


def udp(sport, dport, payload_len):
    return struct.pack('>HHHH', sport, dport, 8 + payload_len, 0)


def dns_query(domain):
    txid  = struct.pack('>H', random.randint(1, 65535))
    flags = struct.pack('>H', 0x0100)
    counts = struct.pack('>HHHH', 1, 0, 0, 0)
    q = b''
    for label in domain.split('.'):
        q += struct.pack('B', len(label)) + label.encode()
    q += b'\x00'
    q += struct.pack('>HH', 1, 1)  # A / IN
    return txid + flags + counts + q


def http_get(host, path='/'):
    return (f"GET {path} HTTP/1.1\r\nHost: {host}\r\n"
            f"User-Agent: DPI-Test/1.0\r\nAccept: */*\r\n\r\n").encode()


# ---------------------------------------------------------------------------
# TLS ClientHello builder
# ---------------------------------------------------------------------------

GREASE_VALUES = [
    0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a,
    0x7a7a, 0x8a8a, 0x9a9a, 0xaaaa, 0xbaba, 0xcaca, 0xdada,
    0xeaea, 0xfafa,
]


def _pack_uint16(v):
    return struct.pack('>H', v)


def _ext(ext_type, body):
    return _pack_uint16(ext_type) + _pack_uint16(len(body)) + body


def _sni_ext(hostname):
    name = hostname.encode()
    entry   = b'\x00' + _pack_uint16(len(name)) + name
    entries = _pack_uint16(len(entry)) + entry
    return _ext(0x0000, entries)


def _supported_groups_ext(groups):
    body  = b''.join(_pack_uint16(g) for g in groups)
    inner = _pack_uint16(len(body)) + body
    return _ext(0x000a, inner)


def _ec_point_formats_ext(fmts):
    inner = struct.pack('B', len(fmts)) + bytes(fmts)
    return _ext(0x000b, inner)


def _supported_versions_ext(versions):
    body  = b''.join(_pack_uint16(v) for v in versions)
    inner = struct.pack('B', len(body)) + body
    return _ext(0x002b, inner)


def _alpn_ext(protocols):
    protos = b''
    for p in protocols:
        pb = p.encode()
        protos += struct.pack('B', len(pb)) + pb
    inner = _pack_uint16(len(protos)) + protos
    return _ext(0x0010, inner)


def _key_share_ext(groups):
    shares = b''
    for g in groups:
        key_bytes = bytes(random.randint(0, 255) for _ in range(32))
        shares += _pack_uint16(g) + _pack_uint16(len(key_bytes)) + key_bytes
    inner = _pack_uint16(len(shares)) + shares
    return _ext(0x0033, inner)


def _ech_ext():
    """Minimal ECH outer ClientHello extension (type 0xfe0d)."""
    # ECH ClientHelloOuter payload — the exact contents don't matter for
    # detection; ECHDetector only checks whether extension type 0xfe0d exists.
    body = bytes([0x00] * 8)  # placeholder ECH config bytes
    return _ext(0xfe0d, body)


def _session_ticket_ext():
    return _ext(0x0023, b'')  # empty, indicating willingness


def _status_request_ext():
    # type ocsp=1, responder_id_list empty, request_extensions empty
    inner = b'\x01\x00\x00\x00\x00'
    return _ext(0x0005, inner)


def _psk_key_exchange_modes_ext():
    return _ext(0x002d, b'\x01\x01')  # psk_dhe_ke


def tls_client_hello(sni, cipher_suites, extensions_bytes):
    """
    Assemble a complete TLS ClientHello record from components.
    cipher_suites: list of int (16-bit)
    extensions_bytes: raw bytes of the extensions section (already assembled)
    """
    client_version = b'\x03\x03'                                  # TLS 1.2 compat
    rand_bytes     = bytes(random.randint(0,255) for _ in range(32))
    session_id_len = b'\x20'
    session_id     = bytes(random.randint(0,255) for _ in range(32))

    cs_bytes  = b''.join(_pack_uint16(c) for c in cipher_suites)
    cs_block  = _pack_uint16(len(cs_bytes)) + cs_bytes

    compression = b'\x01\x00'    # 1 method: null

    ext_len   = _pack_uint16(len(extensions_bytes))

    body = (client_version + rand_bytes + session_id_len + session_id +
            cs_block + compression + ext_len + extensions_bytes)

    # Handshake header: type=0x01 (ClientHello), 3-byte length
    hs_len  = len(body)
    hs_hdr  = b'\x01' + struct.pack('>I', hs_len)[1:]   # 3-byte big-endian

    handshake = hs_hdr + body

    # TLS record: content_type=22 (handshake), version=0x0301, 2-byte length
    record = b'\x16\x03\x01' + _pack_uint16(len(handshake)) + handshake
    return record


# ---------------------------------------------------------------------------
# Pre-defined realistic ClientHello profiles
# (cipher suites and extensions chosen to match real implementations)
# ---------------------------------------------------------------------------

def chrome_client_hello(sni):
    """
    Chrome ~116 ClientHello.
    JA3 raw: 771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-156-157-47-53,
             0-23-65281-10-11-35-16-5-13-18-51-45-43-27-17513-21,29-23-24,0
    """
    grease = random.choice(GREASE_VALUES)
    ciphers = [
        grease,                                    # GREASE (will be skipped by JA3)
        0x1301, 0x1302, 0x1303,                    # TLS_AES_*
        0xc02b, 0xc02f, 0xc02c, 0xc030,
        0xcca9, 0xcca8, 0xc013, 0xc014,
        0x009c, 0x009d, 0x002f, 0x0035,
    ]
    ext_grease = random.choice(GREASE_VALUES)
    exts = (
        _ext(ext_grease, b'\x00')        +  # GREASE ext
        _sni_ext(sni)                    +
        _ext(0xff01, b'\x00')            +  # renegotiation_info (empty)
        _supported_groups_ext([ext_grease, 0x001d, 0x0017, 0x0018]) +
        _ec_point_formats_ext([0x00])    +
        _session_ticket_ext()            +
        _alpn_ext(['h2', 'http/1.1'])    +
        _status_request_ext()            +
        _ext(0x000d, b'\x00\x12'         # signature_algorithms
             b'\x04\x03\x08\x04\x04\x01\x05\x03\x08\x05\x05\x01'
             b'\x08\x06\x06\x01\x02\x01')          +
        _ext(0x0012, b'')                +  # signed_certificate_timestamp
        _key_share_ext([ext_grease, 0x001d]) +
        _psk_key_exchange_modes_ext()    +
        _supported_versions_ext([ext_grease, 0x0304, 0x0303]) +
        _ext(0x001b, b'\x02\x00\x02')   +  # compress_certificate
        _ext(0x4469, b'\x00')            +  # application_settings (ALPS)
        _ext(0x0015,                        # padding
             bytes(random.randint(0,255) for _ in range(10)))
    )
    return tls_client_hello(sni, ciphers, exts)


def firefox_client_hello(sni):
    """
    Firefox ~120 ClientHello.
    """
    ciphers = [
        0x1301, 0x1302, 0x1303,
        0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030,
        0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
    ]
    exts = (
        _sni_ext(sni)                    +
        _ext(0xff01, b'\x00')            +
        _supported_groups_ext([0x001d, 0x0017, 0x0018, 0x0019]) +
        _ec_point_formats_ext([0x00])    +
        _session_ticket_ext()            +
        _alpn_ext(['h2', 'http/1.1'])    +
        _status_request_ext()            +
        _key_share_ext([0x001d])         +
        _supported_versions_ext([0x0304, 0x0303]) +
        _psk_key_exchange_modes_ext()    +
        _ext(0x000d, b'\x00\x12'
             b'\x04\x03\x08\x04\x04\x01\x05\x03\x08\x05\x05\x01'
             b'\x08\x06\x06\x01\x02\x01')
    )
    return tls_client_hello(sni, ciphers, exts)


def curl_client_hello(sni):
    """
    curl / OpenSSL 3.x ClientHello.
    JA3-like profile: fewer extensions, no GREASE, no ALPS.
    """
    ciphers = [
        0x1301, 0x1302, 0x1303,
        0xc02b, 0xc02f, 0xc02c, 0xc030,
        0xcca9, 0xcca8, 0x009c, 0x009d,
        0x002f, 0x0035,
    ]
    exts = (
        _sni_ext(sni)                    +
        _status_request_ext()            +
        _supported_groups_ext([0x001d, 0x0017, 0x0018]) +
        _ec_point_formats_ext([0x00])    +
        _session_ticket_ext()            +
        _alpn_ext(['http/1.1'])          +
        _ext(0x000d, b'\x00\x08'
             b'\x04\x03\x08\x07\x04\x01\x08\x04')  +  # fewer sig algs
        _key_share_ext([0x001d])         +
        _supported_versions_ext([0x0304, 0x0303]) +
        _psk_key_exchange_modes_ext()
    )
    return tls_client_hello(sni, ciphers, exts)


def cobalt_strike_client_hello(sni):
    """
    Cobalt Strike Beacon default ClientHello — distinctive cipher list.
    Should trigger JA3 malware alert if hash matches database.
    """
    ciphers = [
        0x0035, 0x0084, 0x002f, 0x0041,
        0xc013, 0xc014, 0xc00a, 0xc009,   # typical CS default list
        0x0005, 0x0004,
    ]
    exts = (
        _sni_ext(sni)                    +
        _ec_point_formats_ext([0x00, 0x01, 0x02]) +
        _supported_groups_ext([0x0017, 0x0018, 0x0019])
    )
    return tls_client_hello(sni, ciphers, exts)


def ech_client_hello(sni):
    """
    A ClientHello that includes the ECH extension (0xfe0d).
    ECHDetector will classify this flow as ENCRYPTED_SNI.
    """
    ciphers = [0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f]
    exts = (
        _sni_ext(sni)                    +
        _supported_groups_ext([0x001d, 0x0017]) +
        _ec_point_formats_ext([0x00])    +
        _key_share_ext([0x001d])         +
        _supported_versions_ext([0x0304])  +
        _psk_key_exchange_modes_ext()    +
        _ech_ext()                         # <-- triggers ECHDetector
    )
    return tls_client_hello(sni, ciphers, exts)


# ---------------------------------------------------------------------------
# JA3 preview (so we can print expected hashes at generation time)
# ---------------------------------------------------------------------------

def ja3_preview(hello_bytes):
    """
    Compute the JA3 string and MD5 from a raw TLS record, mirroring
    JA3Fingerprinter.java logic (GREASE filtered, same field order).
    Returns (raw_string, md5_hex) or ('','') on parse failure.
    """
    try:
        pos = 5 + 4   # skip TLS record hdr + handshake hdr
        tls_ver = struct.unpack_from('>H', hello_bytes, pos)[0]; pos += 2
        pos += 32     # random
        sid_len = hello_bytes[pos]; pos += 1 + sid_len
        cs_len  = struct.unpack_from('>H', hello_bytes, pos)[0]; pos += 2
        ciphers = []
        for _ in range(cs_len // 2):
            c = struct.unpack_from('>H', hello_bytes, pos)[0]; pos += 2
            if c not in GREASE_VALUES: ciphers.append(c)
        compr_len = hello_bytes[pos]; pos += 1 + compr_len
        if pos + 2 > len(hello_bytes): return ('', '')
        ext_total = struct.unpack_from('>H', hello_bytes, pos)[0]; pos += 2
        ext_end   = pos + ext_total
        exts, curves, fmts = [], [], []
        while pos + 4 <= ext_end:
            etype = struct.unpack_from('>H', hello_bytes, pos)[0]
            elen  = struct.unpack_from('>H', hello_bytes, pos+2)[0]
            pos  += 4
            if etype not in GREASE_VALUES:
                exts.append(etype)
                if etype == 0x000a:
                    ll = struct.unpack_from('>H', hello_bytes, pos)[0]
                    for i in range(0, ll, 2):
                        g = struct.unpack_from('>H', hello_bytes, pos+2+i)[0]
                        if g not in GREASE_VALUES: curves.append(g)
                if etype == 0x000b:
                    fl = hello_bytes[pos]
                    for i in range(fl): fmts.append(hello_bytes[pos+1+i])
            pos += elen
        j = '-'.join(map(str, ciphers))
        e = '-'.join(map(str, exts))
        g = '-'.join(map(str, curves))
        f = '-'.join(map(str, fmts))
        raw = f"{tls_ver},{j},{e},{g},{f}"
        md5 = hashlib.md5(raw.encode()).hexdigest()
        return (raw, md5)
    except Exception:
        return ('', '')


# ---------------------------------------------------------------------------
# Packet assembly helpers
# ---------------------------------------------------------------------------

def write_tls_flow(writer, src_mac, dst_mac, src_ip, dst_ip, src_port, hello_bytes, seq_base):
    DST_PORT = 443
    FLAGS_SYN    = 0x02
    FLAGS_SYNACK = 0x12
    FLAGS_ACK    = 0x10
    FLAGS_PSHACK = 0x18

    E  = lambda s, d: eth(s, d)
    E_ = lambda s, d: eth(s, d)  # alias for clarity

    # SYN
    t = tcp(src_port, DST_PORT, seq_base, 0, FLAGS_SYN)
    ip = ipv4(src_ip, dst_ip, 6, len(t))
    writer.write_packet(E(src_mac, dst_mac) + ip + t)

    # SYN-ACK
    t = tcp(DST_PORT, src_port, seq_base+1000, seq_base+1, FLAGS_SYNACK)
    ip = ipv4(dst_ip, src_ip, 6, len(t))
    writer.write_packet(E(dst_mac, src_mac) + ip + t)

    # ACK
    t = tcp(src_port, DST_PORT, seq_base+1, seq_base+1001, FLAGS_ACK)
    ip = ipv4(src_ip, dst_ip, 6, len(t))
    writer.write_packet(E(src_mac, dst_mac) + ip + t)

    # ClientHello
    t = tcp(src_port, DST_PORT, seq_base+1, seq_base+1001, FLAGS_PSHACK)
    ip = ipv4(src_ip, dst_ip, 6, len(t) + len(hello_bytes))
    writer.write_packet(E(src_mac, dst_mac) + ip + t + hello_bytes)

    # ServerHello (minimal — just so the flow has bidirectional traffic)
    server_hello_stub = bytes([
        0x16, 0x03, 0x03, 0x00, 0x07,  # TLS record: Handshake, TLS 1.2, 7 bytes
        0x02, 0x00, 0x00, 0x03,         # ServerHello hdr (type=2, length=3)
        0x03, 0x03, 0x00,               # version + compression=null
    ])
    t = tcp(DST_PORT, src_port, seq_base+1001, seq_base+1+len(hello_bytes), FLAGS_PSHACK)
    ip = ipv4(dst_ip, src_ip, 6, len(t) + len(server_hello_stub))
    writer.write_packet(E(dst_mac, src_mac) + ip + t + server_hello_stub)

    return seq_base + 20000


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    writer = PCAPWriter('test_dpi.pcap')

    USER_MAC = '00:11:22:33:44:55'
    GW_MAC   = 'aa:bb:cc:dd:ee:ff'
    USER_IP  = '192.168.1.100'
    BLOCKED  = '192.168.1.50'     # will be caught by --block-ip 192.168.1.0/24
    DNS_SRV  = '8.8.8.8'

    seq = 1000

    # ------------------------------------------------------------------
    # 1. Chrome-style TLS flows (6 connections)
    # ------------------------------------------------------------------
    chrome_targets = [
        ('142.250.185.206', 'www.google.com'),
        ('142.250.185.110', 'www.youtube.com'),
        ('157.240.1.35',    'www.facebook.com'),
        ('104.244.42.65',   'twitter.com'),
        ('157.240.1.174',   'www.instagram.com'),
        ('140.82.114.4',    'github.com'),
    ]
    for dst_ip, sni in chrome_targets:
        hello = chrome_client_hello(sni)
        raw, md5 = ja3_preview(hello)
        print(f"  [Chrome ] {sni:30s}  JA3={md5}")
        seq = write_tls_flow(writer, USER_MAC, GW_MAC, USER_IP, dst_ip,
                             random.randint(49152, 65535), hello, seq)

    # ------------------------------------------------------------------
    # 2. Firefox-style TLS flows (3 connections)
    # ------------------------------------------------------------------
    firefox_targets = [
        ('52.94.236.248',  'www.amazon.com'),
        ('23.52.167.61',   'www.netflix.com'),
        ('35.186.224.25',  'zoom.us'),
    ]
    for dst_ip, sni in firefox_targets:
        hello = firefox_client_hello(sni)
        raw, md5 = ja3_preview(hello)
        print(f"  [Firefox] {sni:30s}  JA3={md5}")
        seq = write_tls_flow(writer, USER_MAC, GW_MAC, USER_IP, dst_ip,
                             random.randint(49152, 65535), hello, seq)

    # ------------------------------------------------------------------
    # 3. curl-style TLS flow (2 connections)
    # ------------------------------------------------------------------
    curl_targets = [
        ('104.16.85.20',  'discord.com'),
        ('192.0.78.24',   'api.cloudflare.com'),
    ]
    for dst_ip, sni in curl_targets:
        hello = curl_client_hello(sni)
        raw, md5 = ja3_preview(hello)
        print(f"  [curl   ] {sni:30s}  JA3={md5}")
        seq = write_tls_flow(writer, USER_MAC, GW_MAC, USER_IP, dst_ip,
                             random.randint(49152, 65535), hello, seq)

    # ------------------------------------------------------------------
    # 4. Cobalt Strike-style flow → should trigger malware alert
    # ------------------------------------------------------------------
    hello = cobalt_strike_client_hello('c2.evil-domain.com')
    raw, md5 = ja3_preview(hello)
    print(f"  [CS-C2  ] c2.evil-domain.com               JA3={md5}  ← may trigger malware alert")
    seq = write_tls_flow(writer, USER_MAC, GW_MAC, USER_IP, '185.220.101.5',
                         random.randint(49152, 65535), hello, seq)

    # ------------------------------------------------------------------
    # 5. ECH flow → ECHDetector should classify as ENCRYPTED_SNI
    # ------------------------------------------------------------------
    hello = ech_client_hello('private.example.com')
    raw, md5 = ja3_preview(hello)
    print(f"  [ECH    ] private.example.com               JA3={md5}  ← ECH extension present")
    seq = write_tls_flow(writer, USER_MAC, GW_MAC, USER_IP, '93.184.216.34',
                         random.randint(49152, 65535), hello, seq)

    # ------------------------------------------------------------------
    # 6. HTTP (cleartext) flows
    # ------------------------------------------------------------------
    for dst_ip, host in [('93.184.216.34', 'example.com'),
                          ('185.199.108.153', 'httpbin.org')]:
        sport = random.randint(49152, 65535)
        t  = tcp(sport, 80, seq, 0, 0x02)
        ip = ipv4(USER_IP, dst_ip, 6, len(t))
        writer.write_packet(eth(USER_MAC, GW_MAC) + ip + t)

        h  = http_get(host)
        t  = tcp(sport, 80, seq+1, 1, 0x18)
        ip = ipv4(USER_IP, dst_ip, 6, len(t)+len(h))
        writer.write_packet(eth(USER_MAC, GW_MAC) + ip + t + h)
        seq += 10000

    # ------------------------------------------------------------------
    # 7. DNS queries
    # ------------------------------------------------------------------
    for domain in ['www.google.com', 'www.youtube.com', 'www.facebook.com', 'api.twitter.com']:
        sport = random.randint(49152, 65535)
        d  = dns_query(domain)
        u  = udp(sport, 53, len(d))
        ip = ipv4(USER_IP, DNS_SRV, 17, len(u)+len(d))
        writer.write_packet(eth(USER_MAC, GW_MAC) + ip + u + d)

    # ------------------------------------------------------------------
    # 8. Traffic from 192.168.1.50 (caught by --block-ip 192.168.1.0/24)
    # ------------------------------------------------------------------
    for _ in range(5):
        sport = random.randint(49152, 65535)
        t  = tcp(sport, 443, seq, 0, 0x02)
        ip = ipv4(BLOCKED, '172.217.0.100', 6, len(t))
        writer.write_packet(eth('00:11:22:33:44:56', GW_MAC) + ip + t)
        seq += 1000

    writer.close()
    print(f"\nCreated test_dpi.pcap")
    print(f"  6 Chrome TLS flows   → real cipher suites + GREASE → JA3 computed")
    print(f"  3 Firefox TLS flows  → distinct cipher list        → JA3 computed")
    print(f"  2 curl TLS flows     → minimal extension set       → JA3 computed")
    print(f"  1 Cobalt Strike flow → known malware cipher list   → JA3 malware alert")
    print(f"  1 ECH flow           → extension 0xfe0d present    → ENCRYPTED_SNI")
    print(f"  2 HTTP flows         → cleartext GET requests")
    print(f"  4 DNS queries")
    print(f"  5 packets from {BLOCKED} → blocked by /24 CIDR rule")
    print(f"\nRun: mvn exec:java -Dexec.mainClass='com.packetanalyzer.main.MainDPI'")
    print(f"     \"-Dexec.args=test_dpi.pcap /tmp/out.pcap --lbs 2 --fps 2 --export-json /tmp/flows.json\"")


if __name__ == '__main__':
    main()
