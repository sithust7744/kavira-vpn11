package com.tester1.vpn;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

public final class XrayConfigBuilder {
    private XrayConfigBuilder() {}

    public static String build(ProxyProfile p) {
        try {
            JSONObject root = new JSONObject();

            JSONObject log = new JSONObject();
            log.put("loglevel", "warning");
            root.put("log", log);

            JSONArray inbounds = new JSONArray();
            JSONObject inbound = new JSONObject();
            inbound.put("tag", "tun-in");
            inbound.put("port", 0);
            inbound.put("protocol", "tun");
            JSONObject tunSettings = new JSONObject();
            tunSettings.put("name", "xray0");
            tunSettings.put("mtu", 1500);
            inbound.put("settings", tunSettings);
            inbounds.put(inbound);
            root.put("inbounds", inbounds);

            JSONArray outbounds = new JSONArray();
            JSONObject outbound = new JSONObject();
            outbound.put("tag", "proxy");
            outbound.put("protocol", p.protocol);
            outbound.put("settings", buildProtocolSettings(p));

            if (!"shadowsocks".equals(p.protocol)) {
                outbound.put("streamSettings", buildStreamSettings(p));
            }

            outbounds.put(outbound);
            root.put("outbounds", outbounds);

            JSONObject routing = new JSONObject();
            routing.put("domainStrategy", "AsIs");
            JSONArray rules = new JSONArray();
            JSONObject rule = new JSONObject();
            rule.put("type", "field");
            JSONArray inboundTags = new JSONArray();
            inboundTags.put("tun-in");
            rule.put("inboundTag", inboundTags);
            rule.put("outboundTag", "proxy");
            rules.put(rule);
            routing.put("rules", rules);
            root.put("routing", routing);
            root.put("stats", new JSONObject());
            return root.toString();
        } catch (JSONException e) {
            throw new IllegalStateException("Failed to build Xray config", e);
        }
    }

    private static JSONObject buildProtocolSettings(ProxyProfile p) throws JSONException {
        JSONObject settings = new JSONObject();
        switch (p.protocol) {
            case "vless":
                settings.put("address", p.host);
                settings.put("port", p.port);
                settings.put("id", p.id);
                settings.put("encryption", blankDefault(p.encryption, "none"));
                if (!TextUtil.isBlank(p.flow)) settings.put("flow", p.flow);
                break;
            case "vmess":
                settings.put("address", p.host);
                settings.put("port", p.port);
                settings.put("id", p.id);
                settings.put("security", blankDefault(p.vmessSecurity, "auto"));
                break;
            case "trojan":
                settings.put("address", p.host);
                settings.put("port", p.port);
                settings.put("password", p.password);
                break;
            case "shadowsocks":
                settings.put("address", p.host);
                settings.put("port", p.port);
                settings.put("method", p.method);
                settings.put("password", p.password);
                break;
            default:
                throw new IllegalArgumentException("Unsupported protocol: " + p.protocol);
        }
        return settings;
    }

    private static JSONObject buildStreamSettings(ProxyProfile p) throws JSONException {
        JSONObject stream = new JSONObject();
        stream.put("method", blankDefault(p.transport, "raw"));
        stream.put("security", blankDefault(p.security, "none"));

        if ("reality".equals(p.security)) {
            JSONObject reality = new JSONObject();
            reality.put("serverName", p.sni);
            reality.put("fingerprint", blankDefault(p.fingerprint, "chrome"));
            reality.put("password", p.realityPassword);
            if (!TextUtil.isBlank(p.shortId)) reality.put("shortId", p.shortId);
            if (!TextUtil.isBlank(p.spiderX)) reality.put("spiderX", p.spiderX);
            stream.put("realitySettings", reality);
        } else if ("tls".equals(p.security)) {
            JSONObject tls = new JSONObject();
            if (!TextUtil.isBlank(p.sni)) tls.put("serverName", p.sni);
            if (!TextUtil.isBlank(p.fingerprint)) tls.put("fingerprint", p.fingerprint);
            if (p.allowInsecure) tls.put("allowInsecure", true);
            if (!TextUtil.isBlank(p.alpn)) {
                JSONArray alpn = new JSONArray();
                for (String item : p.alpn.split(",")) {
                    String value = item.trim();
                    if (!value.isEmpty()) alpn.put(value);
                }
                if (alpn.length() > 0) tls.put("alpn", alpn);
            }
            stream.put("tlsSettings", tls);
        }

        switch (p.transport) {
            case "raw":
                JSONObject raw = new JSONObject();
                JSONObject header = new JSONObject();
                String headerType = blankDefault(p.rawHeaderType, "none").toLowerCase();
                header.put("type", headerType);
                if ("http".equals(headerType)) {
                    JSONObject request = new JSONObject();
                    JSONArray paths = new JSONArray();
                    paths.put(blankDefault(p.path, "/"));
                    request.put("path", paths);
                    if (!TextUtil.isBlank(p.transportHost)) {
                        JSONObject headers = new JSONObject();
                        JSONArray hosts = new JSONArray();
                        hosts.put(p.transportHost);
                        headers.put("Host", hosts);
                        request.put("headers", headers);
                    }
                    header.put("request", request);
                }
                raw.put("header", header);
                stream.put("rawSettings", raw);
                break;
            case "websocket":
                JSONObject ws = new JSONObject();
                ws.put("path", blankDefault(p.path, "/"));
                if (!TextUtil.isBlank(p.transportHost)) ws.put("host", p.transportHost);
                stream.put("wsSettings", ws);
                break;
            case "grpc":
                JSONObject grpc = new JSONObject();
                String serviceName = p.serviceName;
                if (TextUtil.isBlank(serviceName) && !TextUtil.isBlank(p.path)) {
                    serviceName = p.path.startsWith("/") ? p.path.substring(1) : p.path;
                }
                if (!TextUtil.isBlank(serviceName)) grpc.put("serviceName", serviceName);
                if (!TextUtil.isBlank(p.authority)) grpc.put("authority", p.authority);
                stream.put("grpcSettings", grpc);
                break;
            case "xhttp":
                JSONObject xhttp = new JSONObject();
                xhttp.put("path", blankDefault(p.path, "/"));
                if (!TextUtil.isBlank(p.transportHost)) xhttp.put("host", p.transportHost);
                if (!TextUtil.isBlank(p.xhttpMode)) xhttp.put("mode", p.xhttpMode);
                JSONObject extra = null;
                if (!TextUtil.isBlank(p.xhttpExtra)) {
                    try {
                        extra = new JSONObject(p.xhttpExtra);
                    } catch (JSONException e) {
                        throw new IllegalArgumentException("XHTTP extra is not valid JSON.");
                    }
                }
                if (!TextUtil.isBlank(p.xPaddingBytes)) {
                    if (extra == null) extra = new JSONObject();
                    if (!extra.has("xPaddingBytes")) extra.put("xPaddingBytes", p.xPaddingBytes);
                }
                if (extra != null) xhttp.put("extra", extra);
                stream.put("xhttpSettings", xhttp);
                break;
            case "httpupgrade":
                JSONObject hu = new JSONObject();
                hu.put("path", blankDefault(p.path, "/"));
                if (!TextUtil.isBlank(p.transportHost)) hu.put("host", p.transportHost);
                stream.put("httpupgradeSettings", hu);
                break;
            default:
                throw new IllegalArgumentException("Unsupported transport: " + p.transport);
        }
        return stream;
    }

    private static String blankDefault(String value, String fallback) {
        return TextUtil.isBlank(value) ? fallback : value;
    }
}
