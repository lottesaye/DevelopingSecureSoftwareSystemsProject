package com.example;

import java.io.*;
import java.nio.charset.StandardCharsets;
import javax.naming.ldap.LdapName;
import javax.naming.ldap.Rdn;
import javax.net.ssl.*;
import java.security.*;
import java.security.cert.X509Certificate;
import java.util.*;
import java.util.Base64;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ConcurrentHashMap;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;
import org.json.JSONObject;
import org.json.JSONArray;
import com.example.TrustAllManager;

public class Main {
    // CAuth server details (for enrollment)
    private static final String CAUTH_HOST = "172.20.0.10";
    private static final int CAUTH_PORT = 8443;
    
    // SP server details (for token verification)
    private static final String SP_HOST = "172.20.0.11";
    private static final int SP_PORT = 8444;
    
    // HO server details (for accepting client connections from CO)
    private static final int HO_SERVER_PORT = 8445;
    private static final String HO_HOST = "172.20.0.12";
    private static final String HO_LOCATION = "Campus-BlueLot";
    
    private static final String TRUSTSTORE_PATH = "./truststore.p12";
    private static final String TRUSTSTORE_PASSWORD = "trustpassword";
    
    // Local storage for HO's credentials
    private static final String HO_KEYSTORE_PATH = "./ho_keystore.p12";
    private static final String HO_KEYSTORE_PASSWORD = "ho_password";
    private static final String HO_KEY_ALIAS = "ho_key";
    
    private static KeyPair hoKeyPair;
    private static X509Certificate hoCertificate;
    private static SSLContext sslContext;
    
    // Parking spots (spot_id -> price)
    private static final Map<String, Double> parkingSpots = new ConcurrentHashMap<>();
    private static final Map<String, String> reservations = new ConcurrentHashMap<>(); // spot_id -> CO_CN
    
    static {
        // Initialize parking spots
        parkingSpots.put("A1", 5.0);
        parkingSpots.put("A2", 5.0);
        parkingSpots.put("B1", 10.0);
        parkingSpots.put("B2", 10.0);
        parkingSpots.put("VIP1", 20.0);
    }

    public static void main(String[] args) {
        // Sleep to allow CAuth and SP to start
        try {
            System.out.println("Waiting for CAuth and SP to start...");
            Thread.sleep(8000);
        } catch (InterruptedException e) {
            e.printStackTrace();
        }
        
        try {
            System.out.println("\n=== Home Owner Starting ===");
            
            // Check if we already have a certificate
            if (hasCertificate()) {
                System.out.println("Found existing certificate, loading from keystore...");
                loadExistingCertificate();
            } else {
                System.out.println("No existing certificate found, enrolling with CAuth...");
                enrollWithCAuth();
            }
            
            if (hoCertificate != null) {
                System.out.println("\n=== Certificate Ready ===");
                System.out.println("Subject: " + hoCertificate.getSubjectX500Principal().getName());
                System.out.println("Valid from: " + hoCertificate.getNotBefore());
                System.out.println("Valid until: " + hoCertificate.getNotAfter());
                System.out.println("Issuer: " + hoCertificate.getIssuerX500Principal().getName());
            }

            // Publish availability and contact info to the SP registry
            registerAvailabilityWithSP();
            
            // Now start the TLS server for clients (CO)
            System.out.println("\n=== Starting HO Server ===");
            startServer();
            
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    private static void registerAvailabilityWithSP() {
        try {
            KeyStore keyStore = KeyStore.getInstance("PKCS12");
            try (FileInputStream fis = new FileInputStream(HO_KEYSTORE_PATH)) {
                keyStore.load(fis, HO_KEYSTORE_PASSWORD.toCharArray());
            }

            KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            kmf.init(keyStore, HO_KEYSTORE_PASSWORD.toCharArray());

            javax.net.ssl.TrustManager[] trustAllManagers = new javax.net.ssl.TrustManager[] {
                new TrustAllManager()
            };

            SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(kmf.getKeyManagers(), trustAllManagers, null);

            SSLSocketFactory factory = ctx.getSocketFactory();
            try (SSLSocket socket = (SSLSocket) factory.createSocket(SP_HOST, SP_PORT);
                 PrintWriter writer = new PrintWriter(socket.getOutputStream(), true);
                 BufferedReader reader = new BufferedReader(new InputStreamReader(socket.getInputStream()))) {

                JSONArray spots = new JSONArray();
                for (Map.Entry<String, Double> entry : parkingSpots.entrySet()) {
                    if (!reservations.containsKey(entry.getKey())) {
                        JSONObject spot = new JSONObject();
                        spot.put("id", entry.getKey());
                        spot.put("price", entry.getValue());
                        spots.put(spot);
                    }
                }

                JSONObject request = new JSONObject();
                request.put("method", "registerAvailability");
                request.put("hoId", hoCertificate != null ? hoCertificate.getSubjectX500Principal().getName() : "HO-unknown");
                request.put("host", HO_HOST);
                request.put("port", HO_SERVER_PORT);
                request.put("location", HO_LOCATION);
                request.put("hoCertificate", hoCertificate != null ? Base64.getEncoder().encodeToString(hoCertificate.getEncoded()) : "");
                request.put("spots", spots);

                writer.println(request.toString());
                String response = reader.readLine();
                if (response != null) {
                    System.out.println("SP registry response: " + response);
                }
            }
        } catch (Exception e) {
            System.err.println("Failed to register availability with SP: " + e.getMessage());
            e.printStackTrace();
        }
    }

    private static String signAck(String payload) {
        try {
            java.security.Signature signature = java.security.Signature.getInstance("SHA256withRSA");
            signature.initSign(hoKeyPair.getPrivate());
            signature.update(payload.getBytes(StandardCharsets.UTF_8));
            return Base64.getEncoder().encodeToString(signature.sign());
        } catch (Exception e) {
            System.err.println("Failed to sign acknowledgement: " + e.getMessage());
            return "";
        }
    }

    private static void notifySPSpotUnavailable(String spotId) {
        try {
            KeyStore keyStore = KeyStore.getInstance("PKCS12");
            try (FileInputStream fis = new FileInputStream(HO_KEYSTORE_PATH)) {
                keyStore.load(fis, HO_KEYSTORE_PASSWORD.toCharArray());
            }

            KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            kmf.init(keyStore, HO_KEYSTORE_PASSWORD.toCharArray());

            javax.net.ssl.TrustManager[] trustAllManagers = new javax.net.ssl.TrustManager[] {
                new TrustAllManager()
            };

            SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(kmf.getKeyManagers(), trustAllManagers, null);

            SSLSocketFactory factory = ctx.getSocketFactory();
            try (SSLSocket socket = (SSLSocket) factory.createSocket(SP_HOST, SP_PORT);
                 PrintWriter writer = new PrintWriter(socket.getOutputStream(), true);
                 BufferedReader reader = new BufferedReader(new InputStreamReader(socket.getInputStream()))) {

                JSONObject request = new JSONObject();
                request.put("method", "updateSpotAvailability");
                request.put("hoId", hoCertificate != null ? hoCertificate.getSubjectX500Principal().getName() : "HO-unknown");
                request.put("spotId", spotId);
                request.put("available", false);

                writer.println(request.toString());
                String response = reader.readLine();
                if (response != null) {
                    System.out.println("SP availability update response: " + response);
                }
            }
        } catch (Exception e) {
            System.err.println("Failed to notify SP of spot unavailability: " + e.getMessage());
        }
    }
    
    private static boolean hasCertificate() {
        File keystoreFile = new File(HO_KEYSTORE_PATH);
        if (!keystoreFile.exists()) {
            return false;
        }
        
        try {
            KeyStore ks = KeyStore.getInstance("PKCS12");
            try (FileInputStream fis = new FileInputStream(HO_KEYSTORE_PATH)) {
                ks.load(fis, HO_KEYSTORE_PASSWORD.toCharArray());
            }
            return ks.containsAlias(HO_KEY_ALIAS);
        } catch (Exception e) {
            return false;
        }
    }
    
    private static void loadExistingCertificate() throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (FileInputStream fis = new FileInputStream(HO_KEYSTORE_PATH)) {
            ks.load(fis, HO_KEYSTORE_PASSWORD.toCharArray());
        }
        
        hoCertificate = (X509Certificate) ks.getCertificate(HO_KEY_ALIAS);
        PrivateKey privateKey = (PrivateKey) ks.getKey(HO_KEY_ALIAS, HO_KEYSTORE_PASSWORD.toCharArray());
        PublicKey publicKey = hoCertificate.getPublicKey();
        hoKeyPair = new KeyPair(publicKey, privateKey);
        
        try {
            hoCertificate.checkValidity();
        } catch (Exception e) {
            System.out.println("Warning: Certificate has expired or is not yet valid!");
        }
    }
    
    private static void enrollWithCAuth() throws Exception {
        System.out.println("Step 1: Generating RSA key pair...");
        hoKeyPair = generateKeyPair();
        System.out.println("Key pair generated successfully");
        
        System.out.println("\nStep 2: Creating Certificate Signing Request (CSR)...");
        PKCS10CertificationRequest csr = createCSR(hoKeyPair);
        System.out.println("CSR created successfully");
        
        System.out.println("\nStep 3: Connecting to CAuth server...");
        X509Certificate[] certChain = requestCertificateFromCAuth(csr);
        hoCertificate = certChain[0];
        if (hoCertificate == null) {
            System.out.println("No certificate received!");
            return;
        }
        System.out.println("Certificate received from CAuth");
        
        System.out.println("\nStep 4: Storing certificate and private key...");
        storeCertificateAndKey(certChain);
        System.out.println("Credentials stored in " + HO_KEYSTORE_PATH);
    }
    
    private static KeyPair generateKeyPair() throws Exception {
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
        keyGen.initialize(2048, new SecureRandom());
        return keyGen.generateKeyPair();
    }
    
    private static PKCS10CertificationRequest createCSR(KeyPair keyPair) throws Exception {
        X500Name subject = new X500Name(
            "CN=HomeOwner-" + System.currentTimeMillis() +
            ", O=Parking System" +
            ", OU=Location-" + HO_LOCATION +
            ", C=BE"
        );
        
        JcaPKCS10CertificationRequestBuilder csrBuilder = 
            new JcaPKCS10CertificationRequestBuilder(subject, keyPair.getPublic());
        
        ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA")
            .build(keyPair.getPrivate());
        
        return csrBuilder.build(signer);
    }
    
    private static X509Certificate[] requestCertificateFromCAuth(PKCS10CertificationRequest csr) throws Exception {
        SSLContext sslContext = SSLContext.getInstance("TLS");
        sslContext.init(null, new javax.net.ssl.TrustManager[]{ new TrustAllManager() }, new SecureRandom());
        
        SSLSocketFactory factory = sslContext.getSocketFactory();
        SSLSocket socket = (SSLSocket) factory.createSocket(CAUTH_HOST, CAUTH_PORT);
        
        System.out.println("Connected to CAuth at " + CAUTH_HOST + ":" + CAUTH_PORT);
        
        try (PrintWriter writer = new PrintWriter(socket.getOutputStream(), true);
             BufferedReader reader = new BufferedReader(new InputStreamReader(socket.getInputStream()))) {
            
            JSONObject request = new JSONObject();
            request.put("method", "signCSR");
            request.put("csr", java.util.Base64.getEncoder().encodeToString(csr.getEncoded()));
            
            System.out.println("Sending CSR to CAuth...");
            writer.println(request.toString());
            
            String response = reader.readLine();
            JSONObject jsonResponse = new JSONObject(response);
            
            System.out.println("Received response from CAuth");
            if (!jsonResponse.getString("response").equals("success")) {
                return new X509Certificate[] { null, null };
            }

            java.security.cert.CertificateFactory cf = 
                java.security.cert.CertificateFactory.getInstance("X.509");
                    
            String certB64 = jsonResponse.getString("certificate");
            byte[] certBytes = java.util.Base64.getDecoder().decode(certB64);
            X509Certificate hoCert = (X509Certificate) cf.generateCertificate(
                new ByteArrayInputStream(certBytes)
            );

            X509Certificate cauthCert = null;
            if (jsonResponse.has("caCertificate")) {
                String caB64 = jsonResponse.getString("caCertificate");
                byte[] caBytes = java.util.Base64.getDecoder().decode(caB64);
                cauthCert = (X509Certificate) cf.generateCertificate(
                    new ByteArrayInputStream(caBytes)
                );
            }
                    
            if (cauthCert != null) {
                return new X509Certificate[] { hoCert, cauthCert };
            } else {
                return new X509Certificate[] { hoCert };
            }
        } finally {
            socket.close();
        }
    }
    
    private static void storeCertificateAndKey(X509Certificate[] chain) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        
        File keystoreFile = new File(HO_KEYSTORE_PATH);
        if (keystoreFile.exists()) {
            try (FileInputStream fis = new FileInputStream(HO_KEYSTORE_PATH)) {
                ks.load(fis, HO_KEYSTORE_PASSWORD.toCharArray());
            }
        } else {
            ks.load(null, null);
        }

        System.out.println("Storing end-entity certificate only");
        if (chain[0] != null) {
            X509Certificate[] endEntityChain = new X509Certificate[] { chain[0] };
            System.out.println("  Subject: " + chain[0].getSubjectX500Principal().getName());
            ks.setKeyEntry(
                HO_KEY_ALIAS,
                hoKeyPair.getPrivate(),
                HO_KEYSTORE_PASSWORD.toCharArray(),
                endEntityChain
            );
        }
        
        try (FileOutputStream fos = new FileOutputStream(HO_KEYSTORE_PATH)) {
            ks.store(fos, HO_KEYSTORE_PASSWORD.toCharArray());
        }
        System.out.println("Certificate stored in " + HO_KEYSTORE_PATH);
    }
    
    private static void startServer() throws Exception {
        KeyStore trustStore = KeyStore.getInstance("PKCS12");
        try (FileInputStream fis = new FileInputStream(TRUSTSTORE_PATH)) {
            trustStore.load(fis, TRUSTSTORE_PASSWORD.toCharArray());
        }
        
        // Use TrustAllManager to accept client certificates from CO (validates cert validity without strict KeyUsage checks)
        javax.net.ssl.TrustManager[] trustAllManagers = new javax.net.ssl.TrustManager[] {
            new TrustAllManager()
        };
        
        KeyStore keyStore = KeyStore.getInstance("PKCS12");
        try (FileInputStream fis = new FileInputStream(HO_KEYSTORE_PATH)) {
            keyStore.load(fis, HO_KEYSTORE_PASSWORD.toCharArray());
        }
        
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(keyStore, HO_KEYSTORE_PASSWORD.toCharArray());
        
        sslContext = SSLContext.getInstance("TLS");
        sslContext.init(kmf.getKeyManagers(), trustAllManagers, null);
        
        SSLServerSocketFactory factory = sslContext.getServerSocketFactory();
        SSLServerSocket serverSocket = (SSLServerSocket) factory.createServerSocket(HO_SERVER_PORT);
        serverSocket.setNeedClientAuth(true);
        
        System.out.println("HO Server started on port " + HO_SERVER_PORT);
        System.out.println("Available parking spots: " + parkingSpots.size());
        System.out.println("Waiting for Car Owners...");
        
        ExecutorService executor = Executors.newCachedThreadPool();
        
        while (true) {
            SSLSocket clientSocket = (SSLSocket) serverSocket.accept();
            executor.submit(new ClientHandler(clientSocket));
        }
    }

    static class ClientHandler implements Runnable {
        private SSLSocket clientSocket;
        
        public ClientHandler(SSLSocket clientSocket) {
            this.clientSocket = clientSocket;
        }
        
        @Override
        public void run() {
            String cn = null;
            try (BufferedReader reader = new BufferedReader(
                    new InputStreamReader(clientSocket.getInputStream()));
                 PrintWriter writer = new PrintWriter(clientSocket.getOutputStream(), true)) {
                
                System.out.println("\n=== Inbound Connection ===");

                clientSocket.startHandshake();
                X509Certificate[] clientCerts = (X509Certificate[]) clientSocket.getSession()
                    .getPeerCertificates();
                String dn = clientCerts[0].getSubjectX500Principal().getName();

                try {
                    LdapName ldapDN = new LdapName(dn);
                    for (Rdn rdn : ldapDN.getRdns()) {
                        if (rdn.getType().equalsIgnoreCase("CN")) {
                            cn = rdn.getValue().toString();
                            break;
                        }
                    }
                } catch (Exception e) {
                    e.printStackTrace();
                }
                
                System.out.println("\n=== " + cn + " Connected ===");
                System.out.println("Client address: " + clientSocket.getRemoteSocketAddress());
                System.out.println("Client certificate: " + clientCerts[0].getSubjectX500Principal().getName());
                
                String inputLine;
                while ((inputLine = reader.readLine()) != null) {
                    try {
                        JSONObject request = new JSONObject(inputLine);
                        System.out.println("\nReceived from " + cn + ": " + request.toString(2));
                        
                        String method = request.getString("method");
                        JSONObject response = new JSONObject();
                        
                        switch (method) {
                            case "listSpots" -> {
                                JSONArray spots = new JSONArray();
                                for (Map.Entry<String, Double> entry : parkingSpots.entrySet()) {
                                    if (!reservations.containsKey(entry.getKey())) {
                                        JSONObject spot = new JSONObject();
                                        spot.put("id", entry.getKey());
                                        spot.put("price", entry.getValue());
                                        spots.put(spot);
                                    }
                                }
                                response.put("status", "success");
                                response.put("spots", spots);
                            }
                            case "reserveSpot" -> {
                                String spotId = request.getString("spotId");
                                JSONObject token = request.getJSONObject("token");
                                String timeslot = request.optString("timeslot", "unspecified");
                                String location = request.optString("location", "unspecified");
                                int tokensRequired = request.optInt("tokensRequired", 1);
                                
                                System.out.println("Reservation request - Spot: " + spotId + ", Timeslot: " + timeslot + ", Location: " + location + ", Tokens: " + tokensRequired);
                                
                                if (!parkingSpots.containsKey(spotId)) {
                                    response.put("status", "error");
                                    response.put("message", "Invalid spot ID");
                                } else if (reservations.containsKey(spotId)) {
                                    response.put("status", "error");
                                    response.put("message", "Spot already reserved");
                                } else {
                                    // Verify token with SP
                                    boolean valid = verifyTokenWithSP(token);
                                    if (valid) {
                                        reservations.put(spotId, cn);
                                        response.put("status", "success");
                                        response.put("message", "Spot " + spotId + " reserved successfully");
                                        String ackPayload = spotId + "|" + cn + "|" + timeslot + "|" + location + "|" + tokensRequired + "|" + System.currentTimeMillis();
                                        response.put("ackPayload", ackPayload);
                                        response.put("ackSignature", signAck(ackPayload));
                                        System.out.println("✓ Token verified, spot " + spotId + " reserved for " + cn + " at " + timeslot);
                                        
                                        // Notify SP that spot is now unavailable
                                        notifySPSpotUnavailable(spotId);
                                    } else {
                                        response.put("status", "error");
                                        response.put("message", "Invalid or already spent token");
                                        String ackPayload = "NOT_OK|" + spotId + "|" + cn + "|" + timeslot + "|" + location + "|" + tokensRequired + "|" + System.currentTimeMillis();
                                        response.put("ackPayload", ackPayload);
                                        response.put("ackSignature", signAck(ackPayload));
                                        System.out.println("✗ Token verification failed for " + cn);
                                    }
                                }
                            }
                            default -> {
                                response.put("status", "error");
                                response.put("message", "Unknown method: " + method);
                            }
                        }
                        
                        writer.println(response.toString());
                        System.out.println("Sent response: " + response.toString(2));
                        
                    } catch (Exception e) {
                        System.err.println("Error processing request: " + e.getMessage());
                        e.printStackTrace();
                        JSONObject errorResponse = new JSONObject();
                        errorResponse.put("status", "error");
                        errorResponse.put("message", "Error processing request");
                        writer.println(errorResponse.toString());
                    }
                }
            
            } catch (Exception e) {
                System.err.println("Error handling client: " + e.getMessage());
                e.printStackTrace();
            } finally {
                try {
                    clientSocket.close();
                    System.out.println("\n" + cn + " disconnected");
                } catch (Exception e) {
                    System.err.println("Error closing socket: " + e.getMessage());
                }
            }
        }
    }
    
    private static boolean verifyTokenWithSP(JSONObject token) {
        // HO verification of tokens:
        // According to the protocol, CO sends:
        // - The y tokens being spent (H^(z-y+1) to H^z)
        // - SP's signature on H^x
        // - The value x-z (tokens already spent)
        
        // HO must:
        // 1. Verify H(H^(z-y+1)) = H^(z-y+2), etc. (chain continuity)
        // 2. Recompute H^x by applying hash x-z times
        // 3. Verify signature on H^x
        
        try {
            // For now, do local verification where possible, but primarily delegate to SP for double-spend check
            KeyStore keyStore = KeyStore.getInstance("PKCS12");
            try (FileInputStream fis = new FileInputStream(HO_KEYSTORE_PATH)) {
                keyStore.load(fis, HO_KEYSTORE_PASSWORD.toCharArray());
            }
            
            KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            kmf.init(keyStore, HO_KEYSTORE_PASSWORD.toCharArray());
            
            // Use TrustAllManager to accept SP's certificate (validates cert validity without strict checks)
            javax.net.ssl.TrustManager[] trustAllManagers = new javax.net.ssl.TrustManager[] {
                new TrustAllManager()
            };
            
            SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(kmf.getKeyManagers(), trustAllManagers, null);
            
            SSLSocketFactory factory = ctx.getSocketFactory();
            SSLSocket socket = (SSLSocket) factory.createSocket(SP_HOST, SP_PORT);
            
            try (PrintWriter writer = new PrintWriter(socket.getOutputStream(), true);
                 BufferedReader reader = new BufferedReader(new InputStreamReader(socket.getInputStream()))) {
                
                // Extract token information
                String chainId = token.optString("chainId", null);
                JSONArray spendTokens = token.optJSONArray("spendTokens", null);
                String signatureOnHxB64 = token.optString("signatureOnHx", null);
                int x = token.optInt("x", 0);
                int remainingZ = token.optInt("remainingZ", 0);
                int y = token.optInt("y", 0); // tokens being spent
                
                if (chainId == null || spendTokens == null) {
                    System.out.println("✗ Token format error: missing chainId or spendTokens");
                    return false;
                }
                
                // Step 1: Local verification of hash chain continuity
                java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
                for (int i = 0; i < spendTokens.length() - 1; i++) {
                    byte[] currentHash = java.util.Base64.getDecoder().decode(
                        spendTokens.getJSONObject(i).getString("hashValue")
                    );
                    byte[] nextHash = java.util.Base64.getDecoder().decode(
                        spendTokens.getJSONObject(i + 1).getString("hashValue")
                    );
                    
                    byte[] computed = md.digest(currentHash);
                    if (!java.util.Arrays.equals(computed, nextHash)) {
                        System.out.println("✗ Hash chain verification failed at index " + i);
                        return false;
                    }
                }
                System.out.println("✓ Local hash chain verification passed");
                
                // Step 2: Send to SP for double-spend check and final verification
                JSONObject request = new JSONObject();
                request.put("method", "verifyToken");
                request.put("chainId", chainId);
                request.put("y", y);
                request.put("remainingZ", remainingZ);
                request.put("signatureOnHx", signatureOnHxB64);
                request.put("spendTokens", spendTokens);
                request.put("x", x);
                
                writer.println(request.toString());
                String response = reader.readLine();
                JSONObject jsonResponse = new JSONObject(response);
                
                String status = jsonResponse.getString("status");
                if (status.equals("valid")) {
                    System.out.println("✓ SP verified token - double-spend check passed");
                    return true;
                } else if (status.equals("doublespend")) {
                    System.out.println("✗ Double-spend detected by SP");
                    return false;
                } else {
                    System.out.println("✗ Token verification failed: " + jsonResponse.optString("message", "unknown error"));
                    return false;
                }
            } finally {
                socket.close();
            }
        } catch (Exception e) {
            System.err.println("Error verifying token with SP: " + e.getMessage());
            e.printStackTrace();
            return false;
        }
    }
}
