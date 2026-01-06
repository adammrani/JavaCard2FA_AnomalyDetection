package com.access.control.core;

import java.io.Serializable;
import java.time.LocalDateTime;
import java.util.Objects;

/**
 * Classe représentant un utilisateur du système de contrôle d'accès.
 * Contient les informations d'identité et d'authentification de l'utilisateur.
 *
 * @author Système de Contrôle d'Accès
 * @version 1.0.0
 */
public class User implements Serializable {
    private static final long serialVersionUID = 1L;

    private String userId;
    private String firstName;
    private String lastName;
    private String email;
    private String pinHash;
    private String encryptedPrivateKey;
    private LocalDateTime createdAt;
    private LocalDateTime lastAuthenticationAt;
    private boolean enabled;

    /*
     * Constructeur complet d'un utilisateur.
     *
     * @param userId identifiant unique de l'utilisateur
     * @param firstName prénom de l'utilisateur
     * @param lastName nom de l'utilisateur
     * @param email adresse email de l'utilisateur
     * @param pinHash hash du PIN (PBKDF2 avec salt)
     * @param encryptedPrivateKey clé privée chiffrée en AES-128-CBC
     */
    public User(String userId, String firstName, String lastName, String email,
                String pinHash, String encryptedPrivateKey) {
        this.userId = Objects.requireNonNull(userId, "userId ne peut pas être null");
        this.firstName = Objects.requireNonNull(firstName, "firstName ne peut pas être null");
        this.lastName = Objects.requireNonNull(lastName, "lastName ne peut pas être null");
        this.email = Objects.requireNonNull(email, "email ne peut pas être null");
        this.pinHash = Objects.requireNonNull(pinHash, "pinHash ne peut pas être null");
        this.encryptedPrivateKey = Objects.requireNonNull(encryptedPrivateKey,
                 "encryptedPrivateKey ne peut pas être null");
        this.createdAt = LocalDateTime.now();
        this.lastAuthenticationAt = null;
        this.enabled = true;
    }

    // --- Getters et Setters nécessaires pour le fonctionnement du système ---

    public String getUserId() {
        return userId;
    }

    public String getFirstName() {
        return firstName;
    }

    public String getLastName() {
        return lastName;
    }

    public String getEmail() {
        return email;
    }

    public String getPinHash() {
        return pinHash;
    }

    public String getEncryptedPrivateKey() {
        return encryptedPrivateKey;
    }

    public boolean isEnabled() {
        return enabled;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    public void setLastAuthenticationAt(LocalDateTime lastAuthenticationAt) {
        this.lastAuthenticationAt = lastAuthenticationAt;
    }

    public LocalDateTime getLastAuthenticationAt() {
        return lastAuthenticationAt;
    }

    public LocalDateTime getCreatedAt() {
        return createdAt;
    }
}
