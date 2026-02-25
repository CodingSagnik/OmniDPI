package com.packetanalyzer.types;

/** Connection lifecycle states. Mirrors C++ ConnectionState enum. */
public enum ConnectionState {
    NEW,
    ESTABLISHED,
    CLASSIFIED,
    BLOCKED,
    CLOSED
}
