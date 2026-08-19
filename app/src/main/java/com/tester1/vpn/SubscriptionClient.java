package com.tester1.vpn;

import android.util.Base64;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

public final class SubscriptionClient {
    private static final int MAX_BYTES = 2 * 1024 * 1024;

    private SubscriptionClient() {}

    public static List<String> fetchSupportedLinks(String urlText) throws Exception {
        if (TextUtil.isBlank(urlText)) throw new IllegalArgumentException("Subscription URL is empty.");
        URL url = new URL(urlText.trim());
        if (!"https".equalsIgnoreCase(url.getProtocol())) {
            throw new IllegalArgumentException("Subscription URL must use HTTPS.");
        }

        HttpURLConnection connection = (HttpURLConnection) url.openConnection();
        connection.setConnectTimeout(15000);
        connection.setReadTimeout(20000);
        connection.setInstanceFollowRedirects(true);
        connection.setRequestProperty("User-Agent", "Tester1/1.3 Android");
        connection.setRequestProperty("Accept", "text/plain,*/*");

        try {
            int code = connection.getResponseCode();
            if (!"https".equalsIgnoreCase(connection.getURL().getProtocol())) {
                throw new IllegalStateException("Subscription redirect must stay on HTTPS.");
            }
            if (code < 200 || code >= 300) throw new IllegalStateException("Subscription HTTP " + code);
            String body;
            try (InputStream in = connection.getInputStream()) {
                body = readLimited(in);
            }
            List<String> links = parseSupportedLinks(body);
            if (links.isEmpty()) throw new IllegalArgumentException("No supported nodes in subscription.");
            return links;
        } finally {
            connection.disconnect();
        }
    }

    public static List<String> parseSupportedLinks(String body) {
        String text = body == null ? "" : body.trim();
        if (text.startsWith("\uFEFF")) text = text.substring(1);

        List<String> direct = extractLinks(text);
        if (!direct.isEmpty()) return direct;

        String decoded = tryDecodeSubscriptionBase64(text);
        if (!TextUtil.isBlank(decoded)) return extractLinks(decoded);
        return new ArrayList<>();
    }

    private static List<String> extractLinks(String text) {
        ArrayList<String> out = new ArrayList<>();
        if (TextUtil.isBlank(text)) return out;

        String[] tokens = text.replace('\r', '\n').split("[\\n\\t ]+");
        for (String token : tokens) {
            String s = token.trim();
            while (!s.isEmpty() && (s.charAt(0) == '`' || s.charAt(0) == '\'' || s.charAt(0) == '"')) {
                s = s.substring(1).trim();
            }
            while (!s.isEmpty() && (s.charAt(s.length() - 1) == '`' || s.charAt(s.length() - 1) == '\'' || s.charAt(s.length() - 1) == '"' || s.charAt(s.length() - 1) == ',')) {
                s = s.substring(0, s.length() - 1).trim();
            }
            if (!ProxyUriParser.isSupportedScheme(s)) continue;
            try {
                ProxyUriParser.parse(s); // validate before exposing it to the VPN service
                out.add(s);
            } catch (Exception ignored) {
            }
        }
        return out;
    }

    private static String tryDecodeSubscriptionBase64(String value) {
        if (TextUtil.isBlank(value)) return "";
        String clean = value.replace("\n", "").replace("\r", "").trim();
        int mod = clean.length() % 4;
        if (mod != 0) clean += "====".substring(mod);
        int[] flags = {Base64.DEFAULT, Base64.URL_SAFE | Base64.NO_WRAP};
        for (int flag : flags) {
            try {
                byte[] bytes = Base64.decode(clean, flag);
                String decoded = new String(bytes, StandardCharsets.UTF_8).trim();
                String lower = decoded.toLowerCase(Locale.ROOT);
                if (lower.contains("vless://") || lower.contains("vmess://") ||
                        lower.contains("trojan://") || lower.contains("ss://")) {
                    return decoded;
                }
            } catch (Exception ignored) {
            }
        }
        return "";
    }

    private static String readLimited(InputStream in) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buffer = new byte[8192];
        int total = 0;
        while (true) {
            int read = in.read(buffer);
            if (read < 0) break;
            total += read;
            if (total > MAX_BYTES) throw new IllegalStateException("Subscription is too large.");
            out.write(buffer, 0, read);
        }
        return out.toString(StandardCharsets.UTF_8.name());
    }
}
