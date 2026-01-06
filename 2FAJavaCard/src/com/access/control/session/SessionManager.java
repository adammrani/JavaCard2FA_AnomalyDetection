package com.access.control.session;

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import javax.crypto.SecretKey;
import io.jsonwebtoken.security.Keys;
import java.nio.charset.StandardCharsets;

import java.time.LocalDateTime;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
/**
 * Gestionnaire des sessions actives.
 * Crée, valide et gère le cycle de vie des sessions.
 */
public class SessionManager {
    private static final Map<String, Session> activeSessions = new ConcurrentHashMap<>();
    
    /**
     * Crée une nouvelle session.
     */
    public static Session createSession(String userId) {
        String sessionId = UUID.randomUUID().toString();
        String token = generateJWT(userId, sessionId);
        
        LocalDateTime expiresAt = LocalDateTime.now()
            .plusMinutes(SessionConfig.SESSION_TIMEOUT_INACTIVITY_MINUTES);
        
        Session session = new Session(sessionId, userId, token, expiresAt);
        activeSessions.put(sessionId, session);
        
        return session;
    }
    
    /**
     * Valide une session existante.
     */
    public static boolean isSessionValid(String sessionId) {
        Session session = activeSessions.get(sessionId);
        if (session == null) {
            return false;
        }
        return session.isValid();
    }
    
    /**
     * Met à jour l'activité de la session.
     */
    public static void updateActivity(String sessionId) {
        Session session = activeSessions.get(sessionId);
        if (session != null) {
            session.updateLastActivity();
        }
    }
    
    /**
     * Récupère une session par son ID.
     */
    public static Session getSession(String sessionId) {
        return activeSessions.get(sessionId);
    }
    
    /**
     * Termine une session.
     */
    public static void invalidateSession(String sessionId) {
        activeSessions.remove(sessionId);
    }
    
    /**
     * Génère un JWT pour la session.
     */
    private static String generateJWT(String userId, String sessionId) {
        // 1. On transforme la String en une vraie clé cryptographique
        SecretKey key = Keys.hmacShaKeyFor(SessionConfig.JWT_SECRET_KEY.getBytes(StandardCharsets.UTF_8));

        return Jwts.builder()
            .claim(SessionConfig.CLAIM_USER_ID, userId)
            .claim(SessionConfig.CLAIM_SESSION_ID, sessionId)
            .setIssuedAt(new Date())
            .setExpiration(new Date(System.currentTimeMillis() + 
                SessionConfig.SESSION_TIMEOUT_INACTIVITY_MINUTES * 60 * 1000))
            // 2. On signe avec l'objet Key et non la String
            .signWith(key, SignatureAlgorithm.HS256)
            .compact();
    }
}