package com.tester1.vpn;

public final class ProxyProfile {
    public String protocol = ""; // vless, vmess, trojan, shadowsocks
    public String host = "";
    public int port;
    public String name = "";

    // Protocol credentials/options
    public String id = "";            // VLESS / VMess UUID
    public String password = "";      // Trojan / Shadowsocks
    public String method = "";        // Shadowsocks cipher
    public String vmessSecurity = "auto";
    public String encryption = "none";
    public String flow = "";

    // Stream security / transport
    public String security = "none";  // none, tls, reality
    public String transport = "raw";  // raw, websocket, grpc, xhttp, httpupgrade
    public String rawHeaderType = "none";

    public String sni = "";
    public String fingerprint = "chrome";
    public String alpn = "";
    public boolean allowInsecure;
    public String realityPassword = "";
    public String shortId = "";
    public String spiderX = "";

    public String path = "";
    public String transportHost = "";
    public String serviceName = "";
    public String authority = "";

    public String xhttpMode = "";
    public String xhttpExtra = "";
    public String xPaddingBytes = "";

    public String displayName() {
        if (!TextUtil.isBlank(name)) return name;
        return protocol.toUpperCase() + " " + host + ":" + port;
    }
}
