package org.sophie.security.net;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;

/**
 * The SSRF guard for server-side fetches of a user-supplied URL: is this address on the public internet? Rejects
 * everything a request from inside the cluster could pivot to — loopback, unspecified, link-local (cloud metadata
 * 169.254.169.254), RFC 1918 / site-local (k3s pod and service CIDRs live here), CGNAT 100.64/10, multicast,
 * broadcast/reserved 240/4, the documentation and benchmarking ranges, IPv6 unique-local fc00::/7, and IPv6 forms
 * that embed an IPv4 address (mapped, compatible, NAT64 64:ff9b::/96, 6to4 2002::/16) when the embedded one is
 * itself not public. Shared from org-service (link previews) for every outbound call to a user-supplied URL: link previews and
 * outgoing webhooks (SafeWebhookPoster).
 */
public final class PublicAddressPolicy {

    private PublicAddressPolicy() {}

    public static boolean isPublic(InetAddress address) {
        if (address.isAnyLocalAddress() || address.isLoopbackAddress() || address.isLinkLocalAddress()
                || address.isSiteLocalAddress() || address.isMulticastAddress()) {
            return false;
        }
        byte[] b = address.getAddress();
        if (address instanceof Inet4Address) {
            return isPublicIpv4(b);
        }
        if (address instanceof Inet6Address) {
            return isPublicIpv6(b);
        }
        return false;
    }

    private static boolean isPublicIpv4(byte[] b) {
        int o0 = b[0] & 0xff;
        int o1 = b[1] & 0xff;
        int o2 = b[2] & 0xff;
        if (o0 == 0 || o0 == 10 || o0 == 127 || o0 >= 224) {         // this-network, private, loopback, multicast+240/4
            return false;
        }
        if (o0 == 100 && o1 >= 64 && o1 <= 127) {                      // CGNAT 100.64.0.0/10
            return false;
        }
        if (o0 == 169 && o1 == 254) {                                  // link-local / cloud metadata
            return false;
        }
        if (o0 == 172 && o1 >= 16 && o1 <= 31) {                       // 172.16.0.0/12
            return false;
        }
        if (o0 == 192 && o1 == 168) {                                  // 192.168.0.0/16
            return false;
        }
        if (o0 == 192 && o1 == 0 && (o2 == 0 || o2 == 2)) {            // IETF protocol assignments, TEST-NET-1
            return false;
        }
        if (o0 == 198 && (o1 == 18 || o1 == 19)) {                     // benchmarking 198.18.0.0/15
            return false;
        }
        if (o0 == 198 && o1 == 51 && o2 == 100) {                      // TEST-NET-2
            return false;
        }
        return !(o0 == 203 && o1 == 0 && o2 == 113);                   // TEST-NET-3
    }

    private static boolean isPublicIpv6(byte[] b) {
        if ((b[0] & 0xfe) == 0xfc) {                                   // unique-local fc00::/7
            return false;
        }
        if ((b[0] & 0xff) == 0xfe && (b[1] & 0xc0) == 0xc0) {          // deprecated site-local fec0::/10
            return false;
        }
        if ((b[0] & 0xff) == 0x20 && (b[1] & 0xff) == 0x01 && (b[2] & 0xff) == 0x0d && (b[3] & 0xff) == 0xb8) {
            return false;                                              // documentation 2001:db8::/32
        }
        if (allZero(b, 0, 10) && (b[10] & 0xff) == 0xff && (b[11] & 0xff) == 0xff) {
            return embeddedIpv4IsPublic(b, 12);                        // IPv4-mapped ::ffff:a.b.c.d
        }
        if (allZero(b, 0, 12)) {
            return false;                                              // ::, ::1 and IPv4-compatible ::a.b.c.d
        }
        if ((b[0] & 0xff) == 0x00 && (b[1] & 0xff) == 0x64 && (b[2] & 0xff) == 0xff && (b[3] & 0xff) == 0x9b
                && allZero(b, 4, 12)) {
            return embeddedIpv4IsPublic(b, 12);                        // NAT64 64:ff9b::/96
        }
        if ((b[0] & 0xff) == 0x20 && (b[1] & 0xff) == 0x02) {
            return embeddedIpv4IsPublic(b, 2);                         // 6to4 2002:a.b.c.d::/48
        }
        return true;
    }

    private static boolean embeddedIpv4IsPublic(byte[] b, int offset) {
        byte[] v4 = new byte[] {b[offset], b[offset + 1], b[offset + 2], b[offset + 3]};
        try {
            return isPublic(InetAddress.getByAddress(v4));
        } catch (UnknownHostException e) {
            return false; // unreachable for a 4-byte array
        }
    }

    private static boolean allZero(byte[] b, int from, int to) {
        for (int i = from; i < to; i++) {
            if (b[i] != 0) {
                return false;
            }
        }
        return true;
    }
}
