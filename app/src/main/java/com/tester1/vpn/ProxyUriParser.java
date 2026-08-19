package com.tester1.vpn;

import android.util.Base64;

import org.json.JSONObject;

import java.io.UnsupportedEncodingException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

public final class ProxyUriParser {
    private ProxyUriParser() {}

    public static ProxyProfile parse(String text) {
        String input = firstSupportedLink(text);
        if (TextUtil.isBlank(input)) {
            throw new IllegalArgumentException("Config is empty or unsupported.");
        }
        String lower = input.toLowerCase(Locale.ROOT);
        if (lower.startsWith("vless://")) return parseVless(input);
        if (lower.startsWith("vmess://")) return parseVmess(input);
        if (lower.startsWith("trojan://")) return parseTrojan(input);
        if (lower.startsWith("ss://")) return parseShadowsocks(input);
        throw new IllegalArgumentException("Supported: VLESS, VMess, Trojan, Outline/Shadowsocks ss://");
    }

    public static boolean isSupportedScheme(String value) {
        if (value == null) return false;
        String s = value.trim().toLowerCase(Locale.ROOT);
        return s.startsWith("vless://") || s.startsWith("vmess://") ||
                s.startsWith("trojan://") || s.startsWith("ss://");
    }

    public static String firstSupportedLink(String text) {
        if (text == null) return "";
        String s = text.trim();
        String lower = s.toLowerCase(Locale.ROOT);
        String[] schemes = {"vless://", "vmess://", "trojan://", "ss://"};
        int best = -1;
        for (String scheme : schemes) {
            int idx = lower.indexOf(scheme);
            if (idx >= 0 && (best < 0 || idx < best)) best = idx;
        }
        if (best < 0) return "";
        s = s.substring(best);
        int end = s.length();
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\n' || c == '\r' || c == '\t' || c == ' ') {
                end = i;
                break;
            }
        }
        s = s.substring(0, end).trim();
        while (!s.isEmpty() && (s.charAt(s.length() - 1) == '`' || s.charAt(s.length() - 1) == '\'' || s.charAt(s.length() - 1) == '"')) {
            s = s.substring(0, s.length() - 1).trim();
        }
        return s;
    }

    private static ProxyProfile parseVless(String input) {
        ParsedUri u = parseAuthorityUri(input, "vless://");
        ProxyProfile p = new ProxyProfile();
        p.protocol = "vless";
        p.id = decode(u.userInfo);
        p.host = u.host;
        p.port = u.port;
        p.name = u.fragment;
        Map<String, String> q = u.query;

        if (TextUtil.isBlank(p.id)) throw new IllegalArgumentException("VLESS UUID is missing.");
        fillCommon(p, q, "none");
        p.flow = value(q, "flow", "");
        p.encryption = value(q, "encryption", "none");
        validateProfile(p);
        return p;
    }

    private static ProxyProfile parseTrojan(String input) {
        ParsedUri u = parseAuthorityUri(input, "trojan://");
        ProxyProfile p = new ProxyProfile();
        p.protocol = "trojan";
        p.password = decode(u.userInfo);
        p.host = u.host;
        p.port = u.port;
        p.name = u.fragment;
        if (TextUtil.isBlank(p.password)) throw new IllegalArgumentException("Trojan password is missing.");
        fillCommon(p, u.query, "tls");
        validateProfile(p);
        return p;
    }

    private static ProxyProfile parseVmess(String input) {
        String body = input.substring("vmess://".length()).trim();
        int hash = body.indexOf('#');
        if (hash >= 0) body = body.substring(0, hash);

        String jsonText = decodeBase64Text(body);
        try {
            JSONObject j = new JSONObject(jsonText);
            ProxyProfile p = new ProxyProfile();
            p.protocol = "vmess";
            p.name = j.optString("ps", "");
            p.host = j.optString("add", "");
            p.port = parsePort(j.opt("port"));
            p.id = j.optString("id", "");
            p.vmessSecurity = firstNonBlank(j.optString("scy", ""), j.optString("security", ""), "auto");
            p.xhttpMode = j.optString("mode", "");
            p.transport = normalizeTransport(j.optString("net", "tcp"), p);
            p.rawHeaderType = j.optString("type", "none");
            p.transportHost = j.optString("host", "");
            p.path = j.optString("path", "");
            p.serviceName = firstNonBlank(j.optString("serviceName", ""), stripLeadingSlash(p.path));
            p.authority = j.optString("authority", "");
            p.sni = firstNonBlank(j.optString("sni", ""), j.optString("serverName", ""));
            p.fingerprint = firstNonBlank(j.optString("fp", ""), "chrome");
            p.alpn = j.optString("alpn", "");
            p.allowInsecure = truthy(j.optString("allowInsecure", ""));
            String tls = j.optString("tls", "").trim().toLowerCase(Locale.ROOT);
            p.security = tls.equals("tls") ? "tls" : (tls.equals("reality") ? "reality" : "none");
            p.realityPassword = firstNonBlank(j.optString("pbk", ""), j.optString("publicKey", ""));
            p.shortId = firstNonBlank(j.optString("sid", ""), j.optString("shortId", ""));
            p.spiderX = firstNonBlank(j.optString("spx", ""), j.optString("spiderX", ""));
            p.xhttpExtra = j.optString("extra", "");
            validateProfile(p);
            return p;
        } catch (Exception e) {
            if (e instanceof IllegalArgumentException) throw (IllegalArgumentException) e;
            throw new IllegalArgumentException("Invalid VMess link.");
        }
    }

    private static ProxyProfile parseShadowsocks(String input) {
        String body = input.substring("ss://".length()).trim();
        String fragment = "";
        int hash = body.indexOf('#');
        if (hash >= 0) {
            fragment = decode(body.substring(hash + 1));
            body = body.substring(0, hash);
        }

        String rawQuery = "";
        int question = body.indexOf('?');
        if (question >= 0) {
            rawQuery = body.substring(question + 1);
            body = body.substring(0, question);
        }
        Map<String, String> q = parseQuery(rawQuery);
        if (!TextUtil.isBlank(value(q, "plugin", ""))) {
            throw new IllegalArgumentException("This Shadowsocks plugin key is not supported.");
        }

        String credential;
        String hostPort;
        int at = body.lastIndexOf('@');
        if (at >= 0) {
            credential = decode(body.substring(0, at));
            if (!credential.contains(":")) credential = decodeBase64Text(credential);
            hostPort = body.substring(at + 1);
        } else {
            String decoded = decodeBase64Text(body);
            int decodedAt = decoded.lastIndexOf('@');
            if (decodedAt <= 0) throw new IllegalArgumentException("Invalid Outline/Shadowsocks key.");
            credential = decoded.substring(0, decodedAt);
            hostPort = decoded.substring(decodedAt + 1);
        }

        int colon = credential.indexOf(':');
        if (colon <= 0) throw new IllegalArgumentException("Shadowsocks cipher/password is invalid.");

        HostPort hp = parseHostPort(hostPort);
        ProxyProfile p = new ProxyProfile();
        p.protocol = "shadowsocks";
        p.method = credential.substring(0, colon);
        p.password = credential.substring(colon + 1);
        p.host = hp.host;
        p.port = hp.port;
        p.name = fragment;
        p.transport = "raw";
        p.security = "none";
        if (TextUtil.isBlank(p.method) || TextUtil.isBlank(p.password)) {
            throw new IllegalArgumentException("Shadowsocks cipher/password is missing.");
        }
        validateHostPort(p);
        return p;
    }

    private static void fillCommon(ProxyProfile p, Map<String, String> q, String defaultSecurity) {
        p.security = value(q, "security", defaultSecurity).toLowerCase(Locale.ROOT);
        p.sni = first(q, "sni", "servername", "peer");
        p.fingerprint = value(q, "fp", "chrome");
        p.alpn = value(q, "alpn", "");
        p.allowInsecure = truthy(first(q, "allowinsecure", "insecure"));
        p.realityPassword = first(q, "pbk", "publickey", "password");
        p.shortId = first(q, "sid", "shortid");
        p.spiderX = first(q, "spx", "spiderx");
        p.path = value(q, "path", "");
        p.transportHost = value(q, "host", "");
        p.serviceName = first(q, "servicename", "service_name");
        p.authority = value(q, "authority", "");
        p.xhttpMode = value(q, "mode", "");
        p.xhttpExtra = value(q, "extra", "");
        p.xPaddingBytes = first(q, "x_padding_bytes", "xpaddingbytes");
        p.transport = normalizeTransport(value(q, "type", "tcp"), p);
        p.rawHeaderType = value(q, "headertype", "none");
    }

    private static String normalizeTransport(String type, ProxyProfile p) {
        String t = TextUtil.isBlank(type) ? "tcp" : type.trim().toLowerCase(Locale.ROOT);
        switch (t) {
            case "tcp":
            case "raw": return "raw";
            case "ws":
            case "websocket": return "websocket";
            case "grpc": return "grpc";
            case "xhttp":
            case "splithttp": return "xhttp";
            case "httpupgrade":
            case "http-upgrade": return "httpupgrade";
            case "http":
            case "h2":
                if (TextUtil.isBlank(p.xhttpMode)) p.xhttpMode = "stream-one";
                return "xhttp";
            default:
                throw new IllegalArgumentException("Unsupported transport: " + type);
        }
    }

    private static void validateProfile(ProxyProfile p) {
        validateHostPort(p);
        if ((p.protocol.equals("vless") || p.protocol.equals("vmess")) && TextUtil.isBlank(p.id)) {
            throw new IllegalArgumentException("UUID is missing.");
        }
        if (!p.security.equals("none") && !p.security.equals("tls") && !p.security.equals("reality")) {
            throw new IllegalArgumentException("Unsupported security: " + p.security);
        }
        if (p.security.equals("reality")) {
            if (TextUtil.isBlank(p.sni)) throw new IllegalArgumentException("REALITY requires SNI.");
            if (TextUtil.isBlank(p.realityPassword)) throw new IllegalArgumentException("REALITY requires public key.");
            if (!(p.transport.equals("raw") || p.transport.equals("xhttp") || p.transport.equals("grpc"))) {
                throw new IllegalArgumentException("REALITY requires RAW, XHTTP, or gRPC.");
            }
        }
        if (p.transport.equals("raw") && !TextUtil.isBlank(p.rawHeaderType) &&
                !p.rawHeaderType.equalsIgnoreCase("none") && !p.rawHeaderType.equalsIgnoreCase("http")) {
            throw new IllegalArgumentException("Unsupported RAW header type: " + p.rawHeaderType);
        }
    }

    private static void validateHostPort(ProxyProfile p) {
        if (TextUtil.isBlank(p.host)) throw new IllegalArgumentException("Server host is missing.");
        if (p.port < 1 || p.port > 65535) throw new IllegalArgumentException("Server port is invalid.");
    }

    private static ParsedUri parseAuthorityUri(String input, String scheme) {
        String body = input.substring(scheme.length());
        String fragment = "";
        int hash = body.indexOf('#');
        if (hash >= 0) {
            fragment = decode(body.substring(hash + 1));
            body = body.substring(0, hash);
        }
        String rawQuery = "";
        int question = body.indexOf('?');
        if (question >= 0) {
            rawQuery = body.substring(question + 1);
            body = body.substring(0, question);
        }
        int at = body.lastIndexOf('@');
        if (at <= 0 || at == body.length() - 1) throw new IllegalArgumentException("Link must contain credential@server:port.");
        ParsedUri out = new ParsedUri();
        out.userInfo = body.substring(0, at);
        HostPort hp = parseHostPort(body.substring(at + 1));
        out.host = hp.host;
        out.port = hp.port;
        out.fragment = fragment;
        out.query = parseQuery(rawQuery);
        return out;
    }

    private static HostPort parseHostPort(String value) {
        String hp = value.trim();
        while (hp.endsWith("/")) hp = hp.substring(0, hp.length() - 1);
        HostPort out = new HostPort();
        if (hp.startsWith("[")) {
            int close = hp.indexOf(']');
            if (close < 0) throw new IllegalArgumentException("Invalid IPv6 address.");
            out.host = decode(hp.substring(1, close));
            if (close + 1 >= hp.length() || hp.charAt(close + 1) != ':') throw new IllegalArgumentException("Server port is missing.");
            out.port = parsePort(hp.substring(close + 2));
            return out;
        }
        int colon = hp.lastIndexOf(':');
        if (colon <= 0 || colon == hp.length() - 1) throw new IllegalArgumentException("Server must be server:port.");
        out.host = decode(hp.substring(0, colon));
        out.port = parsePort(hp.substring(colon + 1));
        return out;
    }

    private static int parsePort(Object value) {
        try {
            return Integer.parseInt(String.valueOf(value).trim());
        } catch (Exception e) {
            throw new IllegalArgumentException("Server port is invalid.");
        }
    }

    private static Map<String, String> parseQuery(String raw) {
        Map<String, String> out = new HashMap<>();
        if (TextUtil.isBlank(raw)) return out;
        for (String part : raw.split("&")) {
            if (part.isEmpty()) continue;
            int idx = part.indexOf('=');
            String k = idx >= 0 ? part.substring(0, idx) : part;
            String v = idx >= 0 ? part.substring(idx + 1) : "";
            out.put(decode(k).toLowerCase(Locale.ROOT), decode(v));
        }
        return out;
    }

    private static String value(Map<String, String> q, String key, String fallback) {
        String v = q.get(key.toLowerCase(Locale.ROOT));
        return v == null ? fallback : v;
    }

    private static String first(Map<String, String> q, String... keys) {
        for (String key : keys) {
            String v = q.get(key.toLowerCase(Locale.ROOT));
            if (!TextUtil.isBlank(v)) return v;
        }
        return "";
    }

    private static String firstNonBlank(String... values) {
        for (String value : values) if (!TextUtil.isBlank(value)) return value;
        return "";
    }

    private static boolean truthy(String value) {
        if (TextUtil.isBlank(value)) return false;
        String v = value.trim().toLowerCase(Locale.ROOT);
        return v.equals("1") || v.equals("true") || v.equals("yes");
    }

    private static String decodeBase64Text(String encoded) {
        if (encoded == null) throw new IllegalArgumentException("Base64 data is empty.");
        String clean = encoded.trim().replace("\n", "").replace("\r", "");
        int mod = clean.length() % 4;
        if (mod != 0) clean += "====".substring(mod);
        int[] flags = {Base64.URL_SAFE | Base64.NO_WRAP, Base64.DEFAULT};
        for (int flag : flags) {
            try {
                byte[] bytes = Base64.decode(clean, flag);
                return new String(bytes, StandardCharsets.UTF_8).trim();
            } catch (Exception ignored) {
            }
        }
        throw new IllegalArgumentException("Invalid Base64 data.");
    }

    private static String decode(String s) {
        if (s == null) return "";
        try {
            return URLDecoder.decode(s.replace("+", "%2B"), "UTF-8");
        } catch (UnsupportedEncodingException | IllegalArgumentException e) {
            return s;
        }
    }

    private static String stripLeadingSlash(String s) {
        if (TextUtil.isBlank(s)) return "";
        return s.startsWith("/") ? s.substring(1) : s;
    }

    private static final class ParsedUri {
        String userInfo;
        String host;
        int port;
        String fragment;
        Map<String, String> query;
    }

    private static final class HostPort {
        String host;
        int port;
    }
}
