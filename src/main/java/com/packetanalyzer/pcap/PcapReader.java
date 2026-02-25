package com.packetanalyzer.pcap;

import java.io.*;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * Reads a PCAP file without any third-party library.
 * Mirrors the C++ PcapReader class exactly.
 *
 * Handles endianness by detecting the magic number 0xa1b2c3d4 (native)
 * vs 0xd4c3b2a1 (swapped) and then reading all subsequent data in the
 * correct byte order.
 */
public class PcapReader implements Closeable {

    private static final long MAGIC_NATIVE = 0xa1b2c3d4L;
    private static final long MAGIC_SWAPPED = 0xd4c3b2a1L;

    private DataInputStream in;
    private PcapGlobalHeader globalHeader;
    private boolean needsByteSwap = false;
    private boolean open = false;

    /**
     * Open a .pcap file for reading.
     * 
     * @return true on success, false on failure.
     */
    public boolean open(String filename) {
        try {
            FileInputStream fis = new FileInputStream(filename);
            // Use a BufferedInputStream for performance
            in = new DataInputStream(new BufferedInputStream(fis));
            readGlobalHeader();
            open = true;
            return true;
        } catch (IOException e) {
            System.err.println("Error: Cannot open file: " + filename + " — " + e.getMessage());
            return false;
        }
    }

    private void readGlobalHeader() throws IOException {
        // Read the 24-byte global header in native (big-endian) first to inspect magic
        byte[] raw = new byte[24];
        int n = in.read(raw);
        if (n < 24)
            throw new IOException("File too short for PCAP global header");

        // Check magic in little-endian first
        long magicLE = Integer.toUnsignedLong(
                ByteBuffer.wrap(raw, 0, 4).order(ByteOrder.LITTLE_ENDIAN).getInt());

        if (magicLE == MAGIC_NATIVE) {
            needsByteSwap = false;
        } else if (magicLE == MAGIC_SWAPPED) {
            needsByteSwap = true;
        } else {
            // Try big-endian magic
            long magicBE = Integer.toUnsignedLong(
                    ByteBuffer.wrap(raw, 0, 4).order(ByteOrder.BIG_ENDIAN).getInt());
            if (magicBE == MAGIC_NATIVE) {
                needsByteSwap = true; // file is big-endian, we're little-endian
            } else {
                throw new IOException(String.format(
                        "Invalid PCAP magic number: 0x%08x", magicLE));
            }
        }

        ByteOrder order = needsByteSwap ? ByteOrder.BIG_ENDIAN : ByteOrder.LITTLE_ENDIAN;
        ByteBuffer buf = ByteBuffer.wrap(raw).order(order);

        globalHeader = new PcapGlobalHeader();
        globalHeader.magicNumber = Integer.toUnsignedLong(buf.getInt());
        globalHeader.versionMajor = Short.toUnsignedInt(buf.getShort());
        globalHeader.versionMinor = Short.toUnsignedInt(buf.getShort());
        globalHeader.thisZone = buf.getInt();
        globalHeader.sigFigs = Integer.toUnsignedLong(buf.getInt());
        globalHeader.snapLen = Integer.toUnsignedLong(buf.getInt());
        globalHeader.network = Integer.toUnsignedLong(buf.getInt());

        System.out.println("Opened PCAP file");
        System.out.println("  Version: " + globalHeader.versionMajor + "." + globalHeader.versionMinor);
        System.out.println("  Snaplen: " + globalHeader.snapLen + " bytes");
        System.out.println("  Link type: " + globalHeader.network +
                (globalHeader.network == 1 ? " (Ethernet)" : ""));
    }

    /**
     * Read the next packet from the file.
     * 
     * @param out RawPacket to fill. Returns false at EOF.
     */
    public boolean readNextPacket(RawPacket out) {
        if (!open)
            return false;
        try {
            byte[] hdrBuf = new byte[16];
            int n = in.read(hdrBuf);
            if (n < 16)
                return false; // EOF

            ByteOrder order = needsByteSwap ? ByteOrder.BIG_ENDIAN : ByteOrder.LITTLE_ENDIAN;
            ByteBuffer buf = ByteBuffer.wrap(hdrBuf).order(order);

            out.header.tsSec = Integer.toUnsignedLong(buf.getInt());
            out.header.tsUsec = Integer.toUnsignedLong(buf.getInt());
            out.header.inclLen = Integer.toUnsignedLong(buf.getInt());
            out.header.origLen = Integer.toUnsignedLong(buf.getInt());

            // Sanity check
            if (out.header.inclLen > globalHeader.snapLen || out.header.inclLen > 65535) {
                System.err.println("Error: Invalid packet length: " + out.header.inclLen);
                return false;
            }

            out.data = new byte[(int) out.header.inclLen];
            int read = 0;
            while (read < out.data.length) {
                int r = in.read(out.data, read, out.data.length - read);
                if (r < 0) {
                    System.err.println("Error: Could not read packet data");
                    return false;
                }
                read += r;
            }
            return true;
        } catch (IOException e) {
            return false;
        }
    }

    /**
     * Expose the global header (needed to write a copy of it to the output file).
     */
    public PcapGlobalHeader getGlobalHeader() {
        return globalHeader;
    }

    public boolean isOpen() {
        return open;
    }

    @Override
    public void close() {
        if (in != null) {
            try {
                in.close();
            } catch (IOException ignored) {
            }
            in = null;
        }
        open = false;
    }

    /**
     * Write a PCAP global header to an output stream (little-endian).
     * Used by output writers to start a new PCAP file.
     */
    public static void writeGlobalHeader(OutputStream os, PcapGlobalHeader hdr) throws IOException {
        ByteBuffer buf = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN);
        buf.putInt((int) hdr.magicNumber);
        buf.putShort((short) hdr.versionMajor);
        buf.putShort((short) hdr.versionMinor);
        buf.putInt(hdr.thisZone);
        buf.putInt((int) hdr.sigFigs);
        buf.putInt((int) hdr.snapLen);
        buf.putInt((int) hdr.network);
        os.write(buf.array());
    }

    /**
     * Write a single packet (header + data) to an output stream (little-endian).
     */
    public static void writePacket(OutputStream os, long tsSec, long tsUsec, byte[] data)
            throws IOException {
        ByteBuffer buf = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN);
        buf.putInt((int) tsSec);
        buf.putInt((int) tsUsec);
        buf.putInt(data.length);
        buf.putInt(data.length);
        os.write(buf.array());
        os.write(data);
    }
}
