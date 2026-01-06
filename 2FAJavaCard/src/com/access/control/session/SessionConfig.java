package com.access.control.session;

/**
 * Configuration des sessions et des timeouts.
 * Constantes pour la gestion des sessions.
 */
public class SessionConfig {
    // Timeouts en minutes
    public static final int SESSION_TIMEOUT_INACTIVITY_MINUTES = 15;
    public static final int SESSION_TIMEOUT_ABSOLUTE_HOURS = 8;
    
    // Grace period en secondes
    public static final int SESSION_GRACE_PERIOD_SECONDS = 30;
    
    // Token refresh threshold en minutes
    public static final int TOKEN_REFRESH_THRESHOLD_MINUTES = 2;
    
    // Algorithme JWT
    public static final String JWT_ALGORITHM = "HMAC-SHA256";
    
    // Clé secrète pour signature JWT (à mettre en configuration sécurisée)
    public static final String JWT_SECRET_KEY = "your-secret-key-change-this-in-production";
    
    // Claims
    public static final String CLAIM_USER_ID = "userId";
    public static final String CLAIM_SESSION_ID = "sessionId";
    public static final String CLAIM_ISSUED_AT = "iat";
    public static final String CLAIM_EXPIRES_AT = "exp";
}