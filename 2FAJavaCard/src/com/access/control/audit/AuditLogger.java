package com.access.control.audit;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule; // <--- IMPORT AJOUTÉ
import java.util.*;
/**
 * Logger d'audit pour la traçabilité complète.
 * Enregistre tous les événements d'authentification et d'accès.
 */
public class AuditLogger {
    private static final Logger logger = LogManager.getLogger(AuditLogger.class);
    private static final ObjectMapper objectMapper = new ObjectMapper();
    private static final List<AccessLog> logs = Collections.synchronizedList(new ArrayList<>());
    
    static {
        // Permet à Jackson de comprendre LocalDateTime
        objectMapper.registerModule(new JavaTimeModule());
        // Pour écrire les dates au format ISO (ex: "2023-10-05T14:30:00") au lieu d'une liste de chiffres
        objectMapper.disable(com.fasterxml.jackson.databind.SerializationFeature.WRITE_DATES_AS_TIMESTAMPS);
    }
    /**
     * Enregistre un événement d'accès.
     */
    public static void logAccess(String userId, AccessLog.EventType eventType, 
                                  String status, String sourceAddress, String terminal) {
        AccessLog log = new AccessLog(userId, eventType, status, sourceAddress, terminal);
        logs.add(log);
        
        try {
            String jsonLog = objectMapper.writeValueAsString(log);
            logger.info("ACCESS_EVENT: {}", jsonLog);
        } catch (Exception e) {
            logger.error("Erreur lors du logging d'accès", e);
        }
    }
    
    /**
     * Récupère tous les logs d'audit.
     */
    public static List<AccessLog> getAllLogs() {
        return new ArrayList<>(logs);
    }
    
    /**
     * Récupère les logs d'un utilisateur spécifique.
     */
    public static List<AccessLog> getUserLogs(String userId) {
        List<AccessLog> userLogs = new ArrayList<>();
        for (AccessLog log : logs) {
            if (log.getUserId().equals(userId)) {
                userLogs.add(log);
            }
        }
        return userLogs;
    }
}