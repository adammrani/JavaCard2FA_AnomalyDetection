package com.access.control.main;

import com.access.control.core.AccessControlSystem;
import com.access.control.core.AuthenticationManager;
import com.access.control.core.User;
import com.access.control.encryption.AES128CBCEncryptor;
import com.access.control.encryption.CryptographyUtils;
import com.access.control.pin.PINManager;
import com.access.control.session.Session;
import com.access.control.audit.AuditLogger;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import java.util.Scanner;


public class BadgeAccessControlApp {
    private static final Logger logger = LogManager.getLogger(BadgeAccessControlApp.class);
    private static final Scanner scanner = new Scanner(System.in);
    
    public static void main(String[] args) {
        logger.info("=== Système de Contrôle d'Accès par Badge avec 2FA ===");
        System.out.println("\n=== Système de Contrôle d'Accès par Badge avec 2FA ===\n");
        
        initializeDemoUsers();
        
        boolean running = true;
        while (running) {
            displayMenu();
            String choice = scanner.nextLine().trim();
            
            switch (choice) {
                case "1":
                    demonstrateAuthentication();
                    break;
                case "2":
                    demonstrateAccessControl();
                    break;
                case "3":
                    viewAuditLogs();
                    break;
                case "4":
                    running = false;
                    System.out.println("Au revoir!");
                    break;
                default:
                    System.out.println("Choix invalide. Veuillez réessayer.");
            }
        }
        
        scanner.close();
    }
    
    private static void displayMenu() {
        System.out.println("\n--- Menu Principal ---");
        System.out.println("1. Démonstration d'Authentification 2FA");
        System.out.println("2. Démonstration du Contrôle d'Accès");
        System.out.println("3. Afficher les Logs d'Audit");
        System.out.println("4. Quitter");
        System.out.print("Veuillez choisir une option: ");
    }
    
    private static void initializeDemoUsers() {
        try {
            // Créer un utilisateur de démonstration
            String demoUserId = "USER001";
            String demoPin = "1234";
            
            // --- CORRECTION DU PROBLÈME DE CLÉ ---
            
            // Au lieu d'une clé aléatoire, on doit générer la clé EXACTEMENT 
            // comme le fait AuthenticationManager (basée sur l'ID utilisateur)
            // Sinon, on ne pourra jamais déchiffrer.
            byte[] encryptionKey = new byte[16];
            byte[] idBytes = demoUserId.getBytes();
            // On remplit les 16 octets avec l'ID utilisateur (padding avec des 0)
            System.arraycopy(idBytes, 0, encryptionKey, 0, Math.min(idBytes.length, 16));

            // On chiffre une fausse "clé privée" (le secret) avec cette clé de chiffrement
            String encryptedPrivateKey = AES128CBCEncryptor.encrypt(
                "PRIVATE_KEY_" + demoUserId, encryptionKey); // On utilise encryptionKey ici
            
            // -------------------------------------
            
            // Créer le hash du PIN
            String pinHash = PINManager.hashPIN(demoPin);
            
            // Créer l'utilisateur
            User user = new User(demoUserId, "Jean", "Dupont", 
                "jean.dupont@example.com", pinHash, encryptedPrivateKey);
            
            AccessControlSystem.registerUser(user);
            
            System.out.println("✓ Utilisateur de démonstration créé");
            System.out.println("  ID: " + demoUserId);
            System.out.println("  PIN: " + demoPin);
            System.out.println();
            
        } catch (Exception e) {
            logger.error("Erreur lors de l'initialisation des utilisateurs", e);
        }
    }
    
    private static void demonstrateAuthentication() {
        System.out.println("\n--- Authentification 2FA ---");
        System.out.print("Veuillez entrer l'ID utilisateur: ");
        String userId = scanner.nextLine().trim();
        
        User user = AccessControlSystem.getUser(userId);
        if (user == null) {
            System.out.println("✗ Utilisateur non trouvé.");
            return;
        }
        
        System.out.print("Veuillez entrer votre PIN: ");
        String pin = scanner.nextLine().trim();
        
        try {
            // CORRECTION ICI : 
            // On ne génère pas une nouvelle clé aléatoire.
            // On récupère la clé chiffrée stockée dans le profil de l'utilisateur (simulation de lecture carte/badge)
            String storedEncryptedKey = user.getEncryptedPrivateKey();
            
            // La méthode authenticate attend un byte[], on convertit donc notre String
            Session session = AuthenticationManager.authenticate(user, pin, storedEncryptedKey.getBytes());
            
            if (session != null) {
                System.out.println("✓ Authentification réussie!");
                System.out.println("  Session ID: " + session.getSessionId());
                System.out.println("  Token: " + session.getToken().substring(0, 50) + "...");
            } else {
                System.out.println("✗ Authentification échouée.");
            }
        } catch (Exception e) {
            System.out.println("✗ Erreur lors de l'authentification: " + e.getMessage());
            logger.error("Erreur d'authentification", e);
        }
    }
    
    private static void demonstrateAccessControl() {
        System.out.println("\n--- Contrôle d'Accès ---");
        System.out.print("Veuillez entrer l'ID utilisateur: ");
        String userId = scanner.nextLine().trim();
        
        System.out.print("Veuillez entrer l'ID de session: ");
        String sessionId = scanner.nextLine().trim();
        
        boolean accessGranted = AccessControlSystem.checkAccess(userId, sessionId);
        
        if (accessGranted) {
            System.out.println("✓ Accès AUTORISÉ");
        } else {
            System.out.println("✗ Accès REFUSÉ");
        }
    }
    
    private static void viewAuditLogs() {
        System.out.println("\n--- Logs d'Audit ---");
        var logs = AuditLogger.getAllLogs();
        
        if (logs.isEmpty()) {
            System.out.println("Aucun log disponible.");
            return;
        }
        
        System.out.println("Total des événements: " + logs.size());
        System.out.println();
        
        for (var log : logs) {
            System.out.println("Utilisateur: " + log.getUserId());
            System.out.println("  Événement: " + log.getEventType());
            System.out.println("  Statut: " + log.getStatus());
            System.out.println("  Horodatage: " + log.getTimestamp());
            System.out.println("  Adresse: " + log.getSourceAddress());
            System.out.println();
        }
    }
}