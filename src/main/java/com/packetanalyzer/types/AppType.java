package com.packetanalyzer.types;

/**
 * Application types detected via SNI / HTTP Host / DNS.
 * Maps directly to the C++ AppType enum.
 */
public enum AppType {
    UNKNOWN,
    HTTP,
    HTTPS,
    DNS,
    TLS,
    QUIC,
    ENCRYPTED_SNI, // TLS 1.3 ECH — SNI is intentionally encrypted
    // Specific applications (detected via SNI)
    GOOGLE,
    FACEBOOK,
    YOUTUBE,
    TWITTER,
    INSTAGRAM,
    NETFLIX,
    AMAZON,
    MICROSOFT,
    APPLE,
    WHATSAPP,
    TELEGRAM,
    TIKTOK,
    SPOTIFY,
    ZOOM,
    DISCORD,
    GITHUB,
    CLOUDFLARE;

    /**
     * Convert enum to human-readable string (mirrors appTypeToString() in
     * types.cpp).
     */
    public String toDisplayString() {
        return switch (this) {
            case UNKNOWN -> "Unknown";
            case HTTP -> "HTTP";
            case HTTPS -> "HTTPS";
            case DNS -> "DNS";
            case TLS -> "TLS";
            case QUIC -> "QUIC";
            case ENCRYPTED_SNI -> "Encrypted SNI (ECH)";
            case GOOGLE -> "Google";
            case FACEBOOK -> "Facebook";
            case YOUTUBE -> "YouTube";
            case TWITTER -> "Twitter/X";
            case INSTAGRAM -> "Instagram";
            case NETFLIX -> "Netflix";
            case AMAZON -> "Amazon";
            case MICROSOFT -> "Microsoft";
            case APPLE -> "Apple";
            case WHATSAPP -> "WhatsApp";
            case TELEGRAM -> "Telegram";
            case TIKTOK -> "TikTok";
            case SPOTIFY -> "Spotify";
            case ZOOM -> "Zoom";
            case DISCORD -> "Discord";
            case GITHUB -> "GitHub";
            case CLOUDFLARE -> "Cloudflare";
        };
    }

    /**
     * Map an SNI/domain string to the corresponding AppType.
     * Mirrors sniToAppType() in types.cpp — case-insensitive substring matching.
     */
    public static AppType fromSni(String sni) {
        if (sni == null || sni.isEmpty())
            return UNKNOWN;
        String s = sni.toLowerCase();

        // YouTube (before Google — more specific)
        if (s.contains("youtube") || s.contains("ytimg") ||
                s.contains("youtu.be") || s.contains("yt3.ggpht"))
            return YOUTUBE;

        // Google
        if (s.contains("google") || s.contains("gstatic") ||
                s.contains("googleapis") || s.contains("ggpht") ||
                s.contains("gvt1"))
            return GOOGLE;

        // Instagram (before Facebook — more specific)
        if (s.contains("instagram") || s.contains("cdninstagram"))
            return INSTAGRAM;

        // WhatsApp (before Facebook)
        if (s.contains("whatsapp") || s.contains("wa.me"))
            return WHATSAPP;

        // Facebook / Meta
        if (s.contains("facebook") || s.contains("fbcdn") ||
                s.contains("fb.com") || s.contains("fbsbx") ||
                s.contains("meta.com"))
            return FACEBOOK;

        // Twitter / X
        if (s.contains("twitter") || s.contains("twimg") ||
                s.contains("x.com") || s.contains("t.co"))
            return TWITTER;

        // Netflix
        if (s.contains("netflix") || s.contains("nflxvideo") ||
                s.contains("nflximg"))
            return NETFLIX;

        // Amazon
        if (s.contains("amazon") || s.contains("amazonaws") ||
                s.contains("cloudfront") || s.contains("aws"))
            return AMAZON;

        // Microsoft
        if (s.contains("microsoft") || s.contains("msn.com") ||
                s.contains("office") || s.contains("azure") ||
                s.contains("live.com") || s.contains("outlook") ||
                s.contains("bing"))
            return MICROSOFT;

        // Apple
        if (s.contains("apple") || s.contains("icloud") ||
                s.contains("mzstatic") || s.contains("itunes"))
            return APPLE;

        // Telegram
        if (s.contains("telegram") || s.contains("t.me"))
            return TELEGRAM;

        // TikTok
        if (s.contains("tiktok") || s.contains("tiktokcdn") ||
                s.contains("musical.ly") || s.contains("bytedance"))
            return TIKTOK;

        // Spotify
        if (s.contains("spotify") || s.contains("scdn.co"))
            return SPOTIFY;

        // Zoom
        if (s.contains("zoom"))
            return ZOOM;

        // Discord
        if (s.contains("discord") || s.contains("discordapp"))
            return DISCORD;

        // GitHub
        if (s.contains("github") || s.contains("githubusercontent"))
            return GITHUB;

        // Cloudflare
        if (s.contains("cloudflare") || s.contains("cf-"))
            return CLOUDFLARE;

        // SNI present but unrecognised → still HTTPS
        return HTTPS;
    }
}
