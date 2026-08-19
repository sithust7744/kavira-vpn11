package com.tester1.vpn;

import android.content.Context;
import android.content.SharedPreferences;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;

import java.nio.charset.StandardCharsets;
import java.security.KeyStore;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * Hidden-owner settings, encrypted with an Android Keystore key bound to this device.
 * This protects values at rest from casual SharedPreferences inspection. A determined
 * attacker controlling the device can still instrument a running client, so this is
 * not presented as perfect DRM/secret protection.
 */
public final class OwnerSettingsStore {
    public static final String MODE_SUBSCRIPTION = "subscription";
    public static final String MODE_MANUAL = "manual";

    // Split so it is not displayed as one obvious string in casual source browsing.
    public static final String DEFAULT_SUBSCRIPTION_URL =
            "https://www.v2nodes.com/subscriptions/country/all/" + "?key=" + "64B99716B36CDE2";

    public static final String DEFAULT_ADSTERRA_SMARTLINK =
            "https://www.effectivecpmnetwork.com/nup8ayx00?key=22d872e0c1dce232cc887fb27547d3f9";

    private static final String PREFS = "tester1_owner_v13";
    private static final String KEY_INITIALIZED = "initialized";
    private static final String KEY_MODE = "mode_blob";
    private static final String KEY_SUB_URL = "subscription_blob";
    private static final String KEY_MANUAL = "manual_blob";
    private static final String KEY_CACHE = "cache_blob";
    private static final String KEY_SMARTLINK = "adsterra_smartlink_blob";

    private static final String KEYSTORE = "AndroidKeyStore";
    private static final String KEY_ALIAS = "tester1_owner_aes_v13";
    private static final int IV_BYTES = 12;

    private OwnerSettingsStore() {}

    public static synchronized void ensureDefaults(Context context) {
        SharedPreferences prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        if (prefs.getBoolean(KEY_INITIALIZED, false)) {
            // Upgrade migration: older Kavira installs may have an empty sponsor link.
            try {
                if (TextUtil.isBlank(read(context, KEY_SMARTLINK))) {
                    write(context, KEY_SMARTLINK, DEFAULT_ADSTERRA_SMARTLINK);
                }
            } catch (Exception ignored) {
                try {
                    write(context, KEY_SMARTLINK, DEFAULT_ADSTERRA_SMARTLINK);
                } catch (Exception ignoredAgain) {
                }
            }
            return;
        }

        String previousManual = "";
        try {
            SecretConfigStore.migrateLegacyIfPresent(context);
            previousManual = SecretConfigStore.load(context);
        } catch (Exception ignored) {
        }

        try {
            write(context, KEY_MODE, MODE_SUBSCRIPTION);
            write(context, KEY_SUB_URL, DEFAULT_SUBSCRIPTION_URL);
            write(context, KEY_MANUAL, previousManual == null ? "" : previousManual.trim());
            write(context, KEY_CACHE, "");
            write(context, KEY_SMARTLINK, DEFAULT_ADSTERRA_SMARTLINK);
            prefs.edit().putBoolean(KEY_INITIALIZED, true).apply();
        } catch (Exception e) {
            throw new IllegalStateException("Could not initialize secure owner settings.", e);
        }
    }

    public static void save(Context context, String mode, String subscriptionUrl, String manualConfig) throws Exception {
        save(context, mode, subscriptionUrl, manualConfig, adsterraSmartLink(context));
    }

    public static void save(Context context, String mode, String subscriptionUrl, String manualConfig, String smartLink) throws Exception {
        if (!MODE_SUBSCRIPTION.equals(mode) && !MODE_MANUAL.equals(mode)) {
            throw new IllegalArgumentException("Invalid owner mode.");
        }
        SharedPreferences prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        String oldUrl = prefs.getBoolean(KEY_INITIALIZED, false) ? read(context, KEY_SUB_URL) : "";
        String newUrl = safe(subscriptionUrl);
        write(context, KEY_MODE, mode);
        write(context, KEY_SUB_URL, newUrl);
        write(context, KEY_MANUAL, safe(manualConfig));
        write(context, KEY_SMARTLINK, safe(smartLink));
        if (!safe(oldUrl).equals(newUrl)) write(context, KEY_CACHE, "");
        prefs.edit().putBoolean(KEY_INITIALIZED, true).apply();
    }

    public static String mode(Context context) throws Exception {
        ensureDefaults(context);
        String mode = read(context, KEY_MODE);
        return MODE_MANUAL.equals(mode) ? MODE_MANUAL : MODE_SUBSCRIPTION;
    }

    public static String subscriptionUrl(Context context) throws Exception {
        ensureDefaults(context);
        return read(context, KEY_SUB_URL);
    }

    public static String manualConfig(Context context) throws Exception {
        ensureDefaults(context);
        return read(context, KEY_MANUAL);
    }

    public static String adsterraSmartLink(Context context) throws Exception {
        ensureDefaults(context);
        return read(context, KEY_SMARTLINK);
    }

    public static void saveCachedNode(Context context, String link) throws Exception {
        ensureDefaults(context);
        write(context, KEY_CACHE, safe(link));
    }

    public static String cachedNode(Context context) throws Exception {
        ensureDefaults(context);
        return read(context, KEY_CACHE);
    }

    private static String safe(String value) {
        return value == null ? "" : value.trim();
    }

    private static void write(Context context, String prefKey, String plainText) throws Exception {
        SecretKey key = getOrCreateKey();
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        byte[] iv = cipher.getIV();
        byte[] encrypted = cipher.doFinal(safe(plainText).getBytes(StandardCharsets.UTF_8));

        byte[] packed = new byte[iv.length + encrypted.length];
        System.arraycopy(iv, 0, packed, 0, iv.length);
        System.arraycopy(encrypted, 0, packed, iv.length, encrypted.length);
        String blob = Base64.encodeToString(packed, Base64.NO_WRAP);
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putString(prefKey, blob).apply();
    }

    private static String read(Context context, String prefKey) throws Exception {
        String blob = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(prefKey, "");
        if (TextUtil.isBlank(blob)) return "";
        byte[] packed = Base64.decode(blob, Base64.NO_WRAP);
        if (packed.length <= IV_BYTES) throw new IllegalStateException("Stored owner setting is damaged.");

        byte[] iv = new byte[IV_BYTES];
        byte[] encrypted = new byte[packed.length - IV_BYTES];
        System.arraycopy(packed, 0, iv, 0, IV_BYTES);
        System.arraycopy(packed, IV_BYTES, encrypted, 0, encrypted.length);

        SecretKey key = getOrCreateKey();
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, iv));
        return new String(cipher.doFinal(encrypted), StandardCharsets.UTF_8);
    }

    private static SecretKey getOrCreateKey() throws Exception {
        KeyStore keyStore = KeyStore.getInstance(KEYSTORE);
        keyStore.load(null);
        if (keyStore.containsAlias(KEY_ALIAS)) {
            KeyStore.SecretKeyEntry entry = (KeyStore.SecretKeyEntry) keyStore.getEntry(KEY_ALIAS, null);
            return entry.getSecretKey();
        }

        KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE);
        KeyGenParameterSpec spec = new KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT
        )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true)
                .build();
        generator.init(spec);
        return generator.generateKey();
    }
}
