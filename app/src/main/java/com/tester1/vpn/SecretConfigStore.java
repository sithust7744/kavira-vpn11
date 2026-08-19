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
 * Stores the owner's VLESS URI encrypted with a device-bound Android Keystore key.
 * This prevents casual extraction from SharedPreferences, but it is not intended to
 * make a client-side VPN credential impossible to recover on a compromised device.
 */
public final class SecretConfigStore {
    private static final String PREFS = "tester1_secure_prefs";
    private static final String KEY_BLOB = "vless_blob_v1";
    private static final String KEYSTORE = "AndroidKeyStore";
    private static final String KEY_ALIAS = "tester1_vless_aes_v1";
    private static final int IV_BYTES = 12;

    // v1.0/v1.1 migration source.
    private static final String LEGACY_PREFS = "tester1_prefs";
    private static final String LEGACY_KEY = "vless_config";

    private SecretConfigStore() {}

    public static void migrateLegacyIfPresent(Context context) {
        SharedPreferences legacy = context.getSharedPreferences(LEGACY_PREFS, Context.MODE_PRIVATE);
        String old = legacy.getString(LEGACY_KEY, "");
        if (TextUtil.isBlank(old)) return;
        try {
            if (!hasConfig(context)) {
                save(context, old.trim());
            }
            legacy.edit().remove(LEGACY_KEY).apply();
        } catch (Exception ignored) {
            // Leave the old value in place if migration fails so it is not destroyed.
        }
    }

    public static boolean hasConfig(Context context) {
        String blob = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .getString(KEY_BLOB, "");
        return !TextUtil.isBlank(blob);
    }

    public static void save(Context context, String plainText) throws Exception {
        if (TextUtil.isBlank(plainText)) {
            throw new IllegalArgumentException("VLESS config is empty.");
        }

        SecretKey key = getOrCreateKey();
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        byte[] iv = cipher.getIV();
        byte[] encrypted = cipher.doFinal(plainText.getBytes(StandardCharsets.UTF_8));

        byte[] packed = new byte[iv.length + encrypted.length];
        System.arraycopy(iv, 0, packed, 0, iv.length);
        System.arraycopy(encrypted, 0, packed, iv.length, encrypted.length);

        String blob = Base64.encodeToString(packed, Base64.NO_WRAP);
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .edit()
                .putString(KEY_BLOB, blob)
                .apply();
    }

    public static String load(Context context) throws Exception {
        String blob = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .getString(KEY_BLOB, "");
        if (TextUtil.isBlank(blob)) return "";

        byte[] packed = Base64.decode(blob, Base64.NO_WRAP);
        if (packed.length <= IV_BYTES) {
            throw new IllegalStateException("Stored configuration is damaged.");
        }

        byte[] iv = new byte[IV_BYTES];
        byte[] encrypted = new byte[packed.length - IV_BYTES];
        System.arraycopy(packed, 0, iv, 0, IV_BYTES);
        System.arraycopy(packed, IV_BYTES, encrypted, 0, encrypted.length);

        SecretKey key = getOrCreateKey();
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, iv));
        byte[] plain = cipher.doFinal(encrypted);
        return new String(plain, StandardCharsets.UTF_8);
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
