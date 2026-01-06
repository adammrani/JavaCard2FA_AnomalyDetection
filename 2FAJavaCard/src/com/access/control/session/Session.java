package com.access.control.session;

import java.time.LocalDateTime;
import java.time.temporal.ChronoUnit;

/**
 * Classe représentant une session utilisateur.
 */
public class Session {
    private String sessionId;
    private String userId;
    private String token;
    private LocalDateTime createdAt;
    private LocalDateTime expiresAt;
    private LocalDateTime lastActivityAt;
    
    public Session(String sessionId, String userId, String token, LocalDateTime expiresAt) {
        this.sessionId = sessionId;
        this.userId = userId;
        this.token = token;
        this.createdAt = LocalDateTime.now();
        this.expiresAt = expiresAt;
        this.lastActivityAt = LocalDateTime.now();
    }
    
    public boolean isExpired() {
        return LocalDateTime.now().isAfter(expiresAt);
    }
    
    public boolean isInactivityTimeoutExceeded() {
        long minutesSinceLastActivity = ChronoUnit.MINUTES.between(lastActivityAt, LocalDateTime.now());
        return minutesSinceLastActivity > SessionConfig.SESSION_TIMEOUT_INACTIVITY_MINUTES;
    }
    
    public boolean isAbsoluteTimeoutExceeded() {
        long hoursSinceCreation = ChronoUnit.HOURS.between(createdAt, LocalDateTime.now());
        return hoursSinceCreation > SessionConfig.SESSION_TIMEOUT_ABSOLUTE_HOURS;
    }
    
    public boolean isValid() {
        return !isExpired() && !isInactivityTimeoutExceeded() && !isAbsoluteTimeoutExceeded();
    }
    
    public void updateLastActivity() {
        this.lastActivityAt = LocalDateTime.now();
    }
    
    public long getElapsedMinutes() {
        return ChronoUnit.MINUTES.between(createdAt, LocalDateTime.now());
    }
    
    // Getters
    public String getSessionId() { return sessionId; }
    public String getUserId() { return userId; }
    public String getToken() { return token; }
    public LocalDateTime getCreatedAt() { return createdAt; }
    public LocalDateTime getExpiresAt() { return expiresAt; }
    public LocalDateTime getLastActivityAt() { return lastActivityAt; }
}