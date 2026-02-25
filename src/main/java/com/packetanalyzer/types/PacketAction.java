package com.packetanalyzer.types;

/** Action to take on a packet. Mirrors C++ PacketAction enum. */
public enum PacketAction {
    FORWARD, // Send to internet / output
    DROP, // Block / discard
    INSPECT, // Needs further inspection
    LOG_ONLY // Forward but log
}
