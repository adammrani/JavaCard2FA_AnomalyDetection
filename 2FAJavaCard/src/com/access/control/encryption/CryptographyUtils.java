package com.access.control.encryption;

import java.security.SecureRandom;
import java.util.Base64;

/**
 * Utilitaires cryptographiques pour les opérations de sécurité.
 */
public class CryptographyUtils {
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private static final int KEY_SIZE = 16; // 128 bits
    private static final int IV_SIZE = 16;  // 128 bits
    
    /**
     * Génère une clé aléatoire de 128 bits.
     * @return clé de 128 bits en bytes
     */
    public static byte[] generateKey() {
        byte[] key = new byte[KEY_SIZE];
        SECURE_RANDOM.nextBytes(key);
        return key;
    }
    
    /**
     * Génère un vecteur d'initialisation aléatoire.
     * @return IV de 128 bits en bytes
     */
    public static byte[] generateIV() {
        byte[] iv = new byte[IV_SIZE];
        SECURE_RANDOM.nextBytes(iv);
        return iv;
    }
    
    /**
     * Encode un tableau de bytes en Base64.
     * @param data données à encoder
     * @return chaîne Base64
     */
    public static String encodeBase64(byte[] data) {
        return Base64.getEncoder().encodeToString(data);
    }
    
    /**
     * Décode une chaîne Base64 en tableau de bytes.
     * @param encodedData chaîne Base64
     * @return données décodées
     */
    public static byte[] decodeBase64(String encodedData) {
        return Base64.getDecoder().decode(encodedData);
    }
}