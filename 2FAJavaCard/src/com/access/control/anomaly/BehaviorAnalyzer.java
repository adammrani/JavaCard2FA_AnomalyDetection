package com.access.control.anomaly;

import com.access.control.audit.AccessLog;
import java.time.LocalDateTime;
import java.time.temporal.ChronoUnit;
import java.util.List;

/**
 * Analyseur de comportement utilisateur.
 * Détecte les patterns inhabituels d'accès.
 */
public class BehaviorAnalyzer {
    public static final int UNUSUAL_HOUR_START = 22; // 10 PM
    public static final int UNUSUAL_HOUR_END = 6;    // 6 AM
    
    /**
     * Vérifie si un accès se fait à une heure inhabituelle.
     */
    public static boolean isUnusualTime() {
        int hour = LocalDateTime.now().getHour();
        return hour >= UNUSUAL_HOUR_START || hour < UNUSUAL_HOUR_END;
    }
    
    /**
     * Détecte un changement de localisation rapide.
     */
    public static boolean detectLocationChange(List<AccessLog> recentLogs, 
                                               String currentLocation) {
        if (recentLogs.isEmpty()) {
            return false;
        }
        
        AccessLog lastLog = recentLogs.get(recentLogs.size() - 1);
        long minutesSinceLast = ChronoUnit.MINUTES.between(
            lastLog.getTimestamp(), LocalDateTime.now());
        
        return !lastLog.getSourceAddress().equals(currentLocation) && 
               minutesSinceLast < 5;
    }
    
    /**
     * Compte les tentatives d'authentification échouées.
     */
    public static int countFailedAttempts(List<AccessLog> recentLogs, String userId) {
        return (int) recentLogs.stream()
            .filter(log -> log.getUserId().equals(userId))
            .filter(log -> log.getStatus().equals("FAILED"))
            .count();
    }
}