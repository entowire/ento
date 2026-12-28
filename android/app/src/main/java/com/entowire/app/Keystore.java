package com.entowire.app;

import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;

import java.security.KeyStore;
import java.util.Arrays;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * Encrypts the device's keys with an AES-256-GCM key that never leaves the phone's key storage. It
 * needs no fingerprint or PIN, because ento also starts in the background.
 */
final class Keystore {
    private static final String ALIAS = "ento-device-keys";
    private static final int IV = 12;

    private Keystore() {
    }

    private static SecretKey key(boolean create) throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        if (create && !ks.containsAlias(ALIAS)) {
            KeyGenerator g = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
            g.init(new KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256)
                    .build());
            g.generateKey();
        }
        SecretKey k = (SecretKey) ks.getKey(ALIAS, null);
        if (k == null) {
            throw new Exception("this phone no longer has the key that protects ento's device keys: leave the network and join again");
        }
        return k;
    }

    static byte[] seal(byte[] secret) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, key(true));
        byte[] sealed = c.doFinal(secret);
        byte[] out = Arrays.copyOf(c.getIV(), IV + sealed.length);
        System.arraycopy(sealed, 0, out, IV, sealed.length);
        return out;
    }

    static byte[] unseal(byte[] sealed) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, key(false), new GCMParameterSpec(128, sealed, 0, IV));
        return c.doFinal(sealed, IV, sealed.length - IV);
    }

    /** Forgets the key, so that nothing it encrypted can be read again. */
    static void forget() throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        ks.deleteEntry(ALIAS);
    }
}
