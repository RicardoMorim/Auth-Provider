package com.ricardo.auth.service;

import com.ricardo.auth.autoconfig.AuthProperties;
import com.ricardo.auth.core.IpResolver;
import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.List;

/**
 * Default {@link IpResolver} implementation.
 * <p>
 * Safe by default: returns {@code request.getRemoteAddr()} unless {@code ricardo.auth.ip-resolver.trusted-proxies}
 * is explicitly configured with trusted proxy IP addresses or CIDR blocks, in which case {@code X-Forwarded-For}
 * is walked right-to-left skipping trusted hops to prevent client header spoofing.
 */
public class SimpleIpResolver implements IpResolver {

    private static final Logger logger = LoggerFactory.getLogger(SimpleIpResolver.class);

    private final List<CidrMatcher> trustedProxies;

    /**
     * Instantiates a default {@code SimpleIpResolver} trusting no proxy headers.
     */
    public SimpleIpResolver() {
        this.trustedProxies = List.of();
    }

    /**
     * Instantiates a {@code SimpleIpResolver} with optional trusted proxy CIDRs from {@link AuthProperties}.
     *
     * @param authProperties the auth properties
     */
    public SimpleIpResolver(AuthProperties authProperties) {
        List<String> configured = (authProperties != null && authProperties.getIpResolver() != null
                && authProperties.getIpResolver().getTrustedProxies() != null)
                ? authProperties.getIpResolver().getTrustedProxies()
                : List.of();
        List<CidrMatcher> parsed = new ArrayList<>();
        for (String entry : configured) {
            if (entry != null && !entry.isBlank()) {
                parsed.add(CidrMatcher.parse(entry.trim()));
            }
        }
        this.trustedProxies = List.copyOf(parsed);
    }

    @Override
    public String resolveIp(HttpServletRequest request) {
        String remoteAddr = request.getRemoteAddr();
        if (remoteAddr == null || remoteAddr.isBlank() || trustedProxies.isEmpty()) {
            return remoteAddr;
        }

        if (!isTrustedProxy(remoteAddr)) {
            return remoteAddr;
        }

        String xff = request.getHeader("X-Forwarded-For");
        if (xff == null || xff.isBlank()) {
            return remoteAddr;
        }

        String[] hops = xff.split(",");
        for (int i = hops.length - 1; i >= 0; i--) {
            String candidate = hops[i].trim();
            if (candidate.isEmpty()) {
                continue;
            }
            if (!isValidIpLiteral(candidate)) {
                logger.debug("Ignoring malformed IP in X-Forwarded-For chain");
                return remoteAddr;
            }
            if (!isTrustedProxy(candidate)) {
                return candidate;
            }
        }

        return remoteAddr;
    }

    private boolean isTrustedProxy(String ip) {
        InetAddress address = parseIpLiteral(ip);
        if (address == null) {
            return false;
        }
        for (CidrMatcher matcher : trustedProxies) {
            if (matcher.matches(address)) {
                return true;
            }
        }
        return false;
    }

    private static boolean isValidIpLiteral(String ip) {
        return parseIpLiteral(ip) != null;
    }

    private static InetAddress parseIpLiteral(String ip) {
        if (ip == null || ip.isBlank()) {
            return null;
        }
        String trimmed = ip.trim();
        // Reject hostnames to avoid DNS lookups during request handling
        boolean looksIpv4 = trimmed.indexOf('.') >= 0 && trimmed.matches("^[0-9.]+$");
        boolean looksIpv6 = trimmed.indexOf(':') >= 0 && trimmed.matches("^[0-9a-fA-F:]+$");
        if (!looksIpv4 && !looksIpv6) {
            return null;
        }
        try {
            return InetAddress.getByName(trimmed);
        } catch (UnknownHostException e) {
            return null;
        }
    }

    private record CidrMatcher(byte[] networkBytes, int prefixLength) {

        static CidrMatcher parse(String cidrOrIp) {
            String[] parts = cidrOrIp.split("/", -1);
            if (parts.length > 2) {
                throw new IllegalArgumentException("Invalid trusted proxy CIDR: " + cidrOrIp);
            }
            InetAddress addr = parseIpLiteral(parts[0]);
            if (addr == null) {
                throw new IllegalArgumentException("Invalid trusted proxy IP address: " + cidrOrIp);
            }
            byte[] bytes = addr.getAddress();
            int maxBits = bytes.length * 8;
            int prefix = maxBits;
            if (parts.length == 2) {
                try {
                    prefix = Integer.parseInt(parts[1].trim());
                } catch (NumberFormatException e) {
                    throw new IllegalArgumentException("Invalid CIDR prefix length: " + cidrOrIp, e);
                }
                if (prefix < 0 || prefix > maxBits) {
                    throw new IllegalArgumentException("CIDR prefix out of range: " + cidrOrIp);
                }
            }
            return new CidrMatcher(bytes, prefix);
        }

        boolean matches(InetAddress candidate) {
            byte[] target = candidate.getAddress();
            if (target.length != networkBytes.length) {
                return false;
            }
            int fullBytes = prefixLength / 8;
            int remainingBits = prefixLength % 8;

            for (int i = 0; i < fullBytes; i++) {
                if (target[i] != networkBytes[i]) {
                    return false;
                }
            }
            if (remainingBits > 0) {
                int mask = (~0) << (8 - remainingBits);
                if ((target[fullBytes] & mask) != (networkBytes[fullBytes] & mask)) {
                    return false;
                }
            }
            return true;
        }
    }
}
