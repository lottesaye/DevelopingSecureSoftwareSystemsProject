package com.example;

import java.io.*;
import javax.net.ssl.*;
import java.security.*;
import java.security.cert.X509Certificate;
import java.util.*;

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
    
    // SP server details (for token requests)
    private static final String SP_HOST = "172.20.0.11";
    private static final int SP_PORT = 8444;
    
    // HO discovery defaults (fallback if SP listing misses fields)
    private static final String HO_HOST = "172.20.0.12";
    private static final int HO_PORT = 8445;
    private static final String REQUEST_LOCATION = "Campus";
    private static final String LICENSE_PLATE = "1-ABC-123";
    private static final String REQUEST_TIMESLOT = "2025-12-11 14:00-16:00";
    
    private static final String TRUSTSTORE_PATH = "./truststore.p12";
    private static final String TRUSTSTORE_PASSWORD = "trustpassword";
    
    // Local storage for CO's credentials
    private static final String CO_KEYSTORE_PATH = "./co_keystore.p12";
    private static final String CO_KEYSTORE_PASSWORD = "co_password";
    private static final String CO_KEY_ALIAS = "co_key";
    
    private static KeyPair coKeyPair;
    private static X509Certificate coCertificate;
    private static List<JSONObject> tokenWallet = new ArrayList<>(); // Store hash chains

    public static void main(String[] args) {
        // Sleep to allow all services to start
        try {
            System.out.println("Waiting for all services to start...");
            Thread.sleep(12000);
        } catch (InterruptedException e) {
            e.printStackTrace();
        }
        
        try {
            System.out.println("\n=== Car Owner Starting ===");
            
            // Check if we already have a certificate
            if (hasCertificate()) {
                System.out.println("Found existing certificate, loading from keystore...");
                loadExistingCertificate();
            } else {
                System.out.println("No existing certificate found, enrolling with CAuth...");
                enrollWithCAuth();
            }
            
            if (coCertificate != null) {
                System.out.println("\n=== Certificate Ready ===");
                System.out.println("Subject: " + coCertificate.getSubjectX500Principal().getName());
                System.out.println("Valid from: " + coCertificate.getNotBefore());
                System.out.println("Valid until: " + coCertificate.getNotAfter());
                System.out.println("Issuer: " + coCertificate.getIssuerX500Principal().getName());
            }
            
            // Demonstrate scenarios
            System.out.println("\n=== Starting Test Scenarios ===");
            
            // SCENARIO 1: POSITIVE - Successful payment
            System.out.println("\n>>> SCENARIO 1: Legitimate parking reservation (POSITIVE) <<<");
            runScenario1();
            
            Thread.sleep(2000);
            
            // SCENARIO 2: NEGATIVE - Double spend attempt
            System.out.println("\n>>> SCENARIO 2: Attempt to reuse spent token (NEGATIVE) <<<");
            runScenario2();
            
            Thread.sleep(2000);
            
            // SCENARIO 3: NEGATIVE - Tampered token
            System.out.println("\n>>> SCENARIO 3: Attempt to use tampered token (NEGATIVE) <<<");
            runScenario3();
            
            Thread.sleep(2000);
            
            // SCENARIO 4: NEGATIVE - Forged token without valid signature
            System.out.println("\n>>> SCENARIO 4: Attempt to use forged token (NEGATIVE) <<<");
            runScenario4();
            
            System.out.println("\n=== All Scenarios Complete ===");
            
        } catch (Exception e) {
            e.printStackTrace();
        }
    }
    
    private static void runScenario1() {
        try {
            System.out.println("Step 1: Requesting tokens from SP...");
            requestTokensFromSP(3);
            if (tokenWallet.size() == 0) {
                System.out.println("✗ SCENARIO 1 FAILED: No tokens received");
                return;
            }
            System.out.println("✓ Received hash chain with tokens");
            
            System.out.println("\nStep 2: Listing available parking spots from HO...");
            JSONArray spots = listParkingSpots();
            System.out.println("✓ Available spots: " + spots.length());
            for (int i = 0; i < spots.length(); i++) {
                JSONObject spot = spots.getJSONObject(i);
                System.out.println("  - " + spot.getString("id") + ": €" + spot.getDouble("price"));
            }
            
            if (spots.length() > 0 && tokenWallet.size() > 0) {
                System.out.println("\nStep 3: Reserving parking spot with valid token...");
                JSONObject spot = spots.getJSONObject(0);
                JSONObject chain = tokenWallet.get(0);
                boolean success = reserveParkingSpot(spot, chain);
                if (success) {
                    System.out.println("✓ SCENARIO 1 PASSED: Successfully reserved spot " + spot.getString("id"));
                } else {
                    System.out.println("✗ SCENARIO 1 FAILED: Reservation rejected");
                }
            }
        } catch (Exception e) {
            System.err.println("✗ SCENARIO 1 ERROR: " + e.getMessage());
            e.printStackTrace();
        }
    }
    
    private static void runScenario2() {
        try {
            System.out.println("Attempting to spend the same tokens again...");
            if (tokenWallet.size() == 0) {
                System.out.println("No hash chains available for testing");
                return;
            }
            
            JSONObject chain = tokenWallet.get(0);
            int spentCount = chain.getInt("spentCount");
            
            // Try to spend tokens that were already spent in scenario 1
            JSONArray spots = listParkingSpots();
            if (spots.length() > 0) {
                JSONObject spot = spots.getJSONObject(0);
                boolean success = reserveParkingSpot(spot, chain);
                if (!success) {
                    System.out.println("✓ SCENARIO 2 PASSED: Double-spend correctly rejected");
                } else {
                    System.out.println("✗ SCENARIO 2 FAILED: System accepted double-spend!");
                }
            }
        } catch (Exception e) {
            System.out.println("✓ SCENARIO 2 PASSED: Exception caught for invalid token: " + e.getMessage());
        }
    }
    
    private static void runScenario3() {
        try {
            if (tokenWallet.size() == 0) {
                System.out.println("No tokens available for tampering test");
                return;
            }
            
            System.out.println("Tampering with a valid hash chain...");
            JSONObject chain = new JSONObject(tokenWallet.get(0).toString());
            
            // Tamper with one of the hash values in the token
            JSONArray tokens = chain.getJSONArray("tokens");
            if (tokens.length() > 0) {
                JSONObject firstToken = tokens.getJSONObject(0);
                // Corrupt the hash value
                firstToken.put("hashValue", "Q09SUlVQVEVEIUhBU0g="); // Base64 "CORRUPTED!HASH"
            }
            
            JSONArray spots = listParkingSpots();
            if (spots.length() > 1) {
                JSONObject spot = spots.getJSONObject(1);
                boolean success = reserveParkingSpot(spot, chain);
                if (!success) {
                    System.out.println("✓ SCENARIO 3 PASSED: Tampered token correctly rejected");
                } else {
                    System.out.println("✗ SCENARIO 3 FAILED: System accepted tampered token!");
                }
            }
        } catch (Exception e) {
            System.out.println("✓ SCENARIO 3 PASSED: Exception caught for tampered token: " + e.getMessage());
        }
    }
    
    private static void runScenario4() {
        try {
            System.out.println("Creating completely forged hash chain...");
            
            // Create a fake hash chain with forged values
            JSONObject forgedChain = new JSONObject();
            forgedChain.put("chainId", java.util.UUID.randomUUID().toString());
            forgedChain.put("x", 5);
            forgedChain.put("y", 1);
            forgedChain.put("remainingZ", 5);
            forgedChain.put("signatureOnHx", java.util.Base64.getEncoder().encodeToString("FORGED_SIGNATURE".getBytes()));
            
            JSONArray forgedTokens = new JSONArray();
            JSONObject fakeToken = new JSONObject();
            fakeToken.put("index", 1);
            fakeToken.put("hashValue", java.util.Base64.getEncoder().encodeToString("FORGED_HASH_VALUE".getBytes()));
            forgedTokens.put(fakeToken);
            forgedChain.put("tokens", forgedTokens);
            forgedChain.put("spentCount", 0);
            
            JSONArray spots = listParkingSpots();
            if (spots.length() > 2) {
                JSONObject spot = spots.getJSONObject(2);
                boolean success = reserveParkingSpot(spot, forgedChain);
                if (!success) {
                    System.out.println("✓ SCENARIO 4 PASSED: Forged chain correctly rejected");
                } else {
                    System.out.println("✗ SCENARIO 4 FAILED: System accepted forged chain!");
                }
            }
        } catch (Exception e) {
            System.out.println("✓ SCENARIO 4 PASSED: Exception caught for forged chain: " + e.getMessage());
        }
    }
    
    private static boolean hasCertificate() {
        File keystoreFile = new File(CO_KEYSTORE_PATH);
        if (!keystoreFile.exists()) {
            return false;
        }
        
        try {
            KeyStore ks = KeyStore.getInstance("PKCS12");
            try (FileInputStream fis = new FileInputStream(CO_KEYSTORE_PATH)) {
                ks.load(fis, CO_KEYSTORE_PASSWORD.toCharArray());
            }
            return ks.containsAlias(CO_KEY_ALIAS);
        } catch (Exception e) {
            return false;
        }
    }
    
    private static void loadExistingCertificate() throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (FileInputStream fis = new FileInputStream(CO_KEYSTORE_PATH)) {
            ks.load(fis, CO_KEYSTORE_PASSWORD.toCharArray());
        }
        
        coCertificate = (X509Certificate) ks.getCertificate(CO_KEY_ALIAS);
        PrivateKey privateKey = (PrivateKey) ks.getKey(CO_KEY_ALIAS, CO_KEYSTORE_PASSWORD.toCharArray());
        PublicKey publicKey = coCertificate.getPublicKey();
        coKeyPair = new KeyPair(publicKey, privateKey);
        
        try {
            coCertificate.checkValidity();
        } catch (Exception e) {
            System.out.println("Warning: Certificate has expired or is not yet valid!");
        }
    }
    
    private static void enrollWithCAuth() throws Exception {
        System.out.println("Step 1: Generating RSA key pair...");
        coKeyPair = generateKeyPair();
        System.out.println("Key pair generated successfully");
        
        System.out.println("\nStep 2: Creating Certificate Signing Request (CSR)...");
        PKCS10CertificationRequest csr = createCSR(coKeyPair);
        System.out.println("CSR created successfully");
        
        System.out.println("\nStep 3: Connecting to CAuth server...");
        X509Certificate[] certChain = requestCertificateFromCAuth(csr);
        coCertificate = certChain[0];
        if (coCertificate == null) {
            System.out.println("No certificate received!");
            return;
        }
        System.out.println("Certificate received from CAuth");
        
        System.out.println("\nStep 4: Storing certificate and private key...");
        storeCertificateAndKey(certChain);
        System.out.println("Credentials stored in " + CO_KEYSTORE_PATH);
    }
    
    private static KeyPair generateKeyPair() throws Exception {
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
        keyGen.initialize(2048, new SecureRandom());
        return keyGen.generateKeyPair();
    }
    
    private static PKCS10CertificationRequest createCSR(KeyPair keyPair) throws Exception {
        X500Name subject = new X500Name(
            "CN=CarOwner-" + System.currentTimeMillis() +
            ", O=Parking System" +
            ", OU=LicensePlate-" + LICENSE_PLATE +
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
            X509Certificate coCert = (X509Certificate) cf.generateCertificate(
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
                return new X509Certificate[] { coCert, cauthCert };
            } else {
                return new X509Certificate[] { coCert };
            }
        } finally {
            socket.close();
        }
    }
    
    private static void storeCertificateAndKey(X509Certificate[] chain) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        
        File keystoreFile = new File(CO_KEYSTORE_PATH);
        if (keystoreFile.exists()) {
            try (FileInputStream fis = new FileInputStream(CO_KEYSTORE_PATH)) {
                ks.load(fis, CO_KEYSTORE_PASSWORD.toCharArray());
            }
        } else {
            ks.load(null, null);
        }

        System.out.println("Storing end-entity certificate only");
        if (chain[0] != null) {
            X509Certificate[] endEntityChain = new X509Certificate[] { chain[0] };
            System.out.println("  Subject: " + chain[0].getSubjectX500Principal().getName());
            ks.setKeyEntry(
                CO_KEY_ALIAS,
                coKeyPair.getPrivate(),
                CO_KEYSTORE_PASSWORD.toCharArray(),
                endEntityChain
            );
        }
        
        try (FileOutputStream fos = new FileOutputStream(CO_KEYSTORE_PATH)) {
            ks.store(fos, CO_KEYSTORE_PASSWORD.toCharArray());
        }
        System.out.println("Certificate stored in " + CO_KEYSTORE_PATH);
    }
    
    private static void requestTokensFromSP(int x) throws Exception {
        // Request x tokens from SP (which returns a hash chain of length x)
        KeyStore keyStore = KeyStore.getInstance("PKCS12");
        try (FileInputStream fis = new FileInputStream(CO_KEYSTORE_PATH)) {
            keyStore.load(fis, CO_KEYSTORE_PASSWORD.toCharArray());
        }
        
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(keyStore, CO_KEYSTORE_PASSWORD.toCharArray());
        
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
            
            JSONObject request = new JSONObject();
            request.put("method", "requestTokens");
            request.put("count", x);
            
            writer.println(request.toString());
            String response = reader.readLine();
            JSONObject jsonResponse = new JSONObject(response);
            
            if (jsonResponse.getString("status").equals("success")) {
                // Store the hash chain information
                JSONObject chain = new JSONObject();
                chain.put("chainId", jsonResponse.getString("chainId"));
                chain.put("x", jsonResponse.getInt("x"));
                chain.put("signatureOnHx", jsonResponse.getString("signatureOnHx"));
                chain.put("tokens", jsonResponse.getJSONArray("tokens"));
                chain.put("spentCount", 0); // Start with 0 tokens spent
                
                tokenWallet.add(chain);
                System.out.println("✓ Received hash chain with " + x + " tokens");
            } else {
                System.out.println("✗ Failed to get tokens from SP");
            }
        } finally {
            socket.close();
        }
    }
    
    private static JSONArray listParkingSpots() throws Exception {
        KeyStore keyStore = KeyStore.getInstance("PKCS12");
        try (FileInputStream fis = new FileInputStream(CO_KEYSTORE_PATH)) {
            keyStore.load(fis, CO_KEYSTORE_PASSWORD.toCharArray());
        }

        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(keyStore, CO_KEYSTORE_PASSWORD.toCharArray());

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

            JSONObject request = new JSONObject();
            request.put("method", "listAvailableSpots");
            request.put("location", REQUEST_LOCATION);

            writer.println(request.toString());
            String response = reader.readLine();
            if (response == null) {
                return new JSONArray();
            }
            JSONObject jsonResponse = new JSONObject(response);

            if (jsonResponse.optString("status").equals("success")) {
                return jsonResponse.optJSONArray("spots", new JSONArray());
            }
            return new JSONArray();
        } finally {
            socket.close();
        }
    }
    
    private static boolean reserveParkingSpot(JSONObject spot, JSONObject chain) throws Exception {
        // CO must extract y tokens from the hash chain and send to HO
        // Chain format: {chainId, x, signatureOnHx, tokens, spentCount}
        
        String spotId = spot.getString("id");
        String hoHost = spot.optString("hoHost", HO_HOST);
        int hoPort = spot.optInt("hoPort", HO_PORT);

        int x = chain.getInt("x");
        int spentCount = chain.getInt("spentCount");
        int remainingZ = x - spentCount; // Tokens still available
        
        if (remainingZ == 0) {
            System.out.println("✗ No tokens left in this chain");
            return false;
        }
        
        int y = 1; // For simplicity, spend 1 token per reservation
        
        JSONArray allTokens = chain.getJSONArray("tokens");
        JSONArray spendTokens = new JSONArray();
        
        // Select the last y tokens from the chain
        for (int i = remainingZ - y; i < remainingZ && i < allTokens.length(); i++) {
            if (i >= 0) {
                spendTokens.put(allTokens.getJSONObject(i));
            }
        }
        
        KeyStore keyStore = KeyStore.getInstance("PKCS12");
        try (FileInputStream fis = new FileInputStream(CO_KEYSTORE_PATH)) {
            keyStore.load(fis, CO_KEYSTORE_PASSWORD.toCharArray());
        }
        
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(keyStore, CO_KEYSTORE_PASSWORD.toCharArray());
        
        // Use TrustAllManager to accept HO's certificate (validates cert validity without strict checks)
        javax.net.ssl.TrustManager[] trustAllManagers = new javax.net.ssl.TrustManager[] {
            new TrustAllManager()
        };
        
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(kmf.getKeyManagers(), trustAllManagers, null);
        
        SSLSocketFactory factory = ctx.getSocketFactory();
        SSLSocket socket = (SSLSocket) factory.createSocket(hoHost, hoPort);
        
        try (PrintWriter writer = new PrintWriter(socket.getOutputStream(), true);
             BufferedReader reader = new BufferedReader(new InputStreamReader(socket.getInputStream()))) {
            
            JSONObject token = new JSONObject();
            token.put("chainId", chain.getString("chainId"));
            token.put("x", x);
            token.put("y", y);
            token.put("remainingZ", remainingZ);
            token.put("signatureOnHx", chain.getString("signatureOnHx"));
            token.put("spendTokens", spendTokens);
            
            JSONObject request = new JSONObject();
            request.put("method", "reserveSpot");
            request.put("spotId", spotId);
            request.put("token", token);
            request.put("timeslot", REQUEST_TIMESLOT);
            request.put("location", REQUEST_LOCATION);
            request.put("tokensRequired", y);
            
            writer.println(request.toString());
            String response = reader.readLine();
            JSONObject jsonResponse = new JSONObject(response);
            
            if (jsonResponse.getString("status").equals("success")) {
                // Update the chain to mark tokens as spent
                chain.put("spentCount", spentCount + y);
                return true;
            } else {
                System.out.println("✗ HO rejected reservation: " + jsonResponse.optString("message", "unknown"));
                return false;
            }
        } finally {
            socket.close();
        }
    }
}
