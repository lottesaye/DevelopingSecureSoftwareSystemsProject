package com.example;

import java.io.*;

import javax.naming.ldap.LdapName;
import javax.naming.ldap.Rdn;
import javax.net.ssl.*;
import java.security.*;
import java.security.cert.X509Certificate;
import java.util.Date;
import java.util.Map;
import java.util.Base64;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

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
    
    // SP server details (for accepting client connections)
    private static final int SP_SERVER_PORT = 8444;
    
    private static final String TRUSTSTORE_PATH = "./truststore.p12";
    private static final String TRUSTSTORE_PASSWORD = "trustpassword";
    
    // Local storage for SP's credentials
    private static final String SP_KEYSTORE_PATH = "./sp_keystore.p12";
    private static final String SP_KEYSTORE_PASSWORD = "sp_password";
    private static final String SP_KEY_ALIAS = "sp_key";
    
    private static final String HASH_ALGORITHM = "SHA-256";

    private static KeyPair spKeyPair;
    private static X509Certificate spCertificate;
    private static SSLContext sslContext;
    // Simple in-memory token store: tokenId -> tokenData
    private static final ConcurrentHashMap<String, String> issuedTokens = new ConcurrentHashMap<>();
    private static final Map<String, String> hoRegistry = new ConcurrentHashMap<>();

    public static void main(String[] args) {
        // Sleep to allow CAuth to start
        try {
            System.out.println("Waiting for CAuth to start...");
            Thread.sleep(5000);
        } catch (InterruptedException e) {
            e.printStackTrace();
        }
        
        try {
            System.out.println("\n=== Service Provider Starting ===");
            
            // Check if we already have a certificate
            if (hasCertificate()) {
                System.out.println("Found existing certificate, loading from keystore...");
                loadExistingCertificate();
            } else {
                System.out.println("No existing certificate found, enrolling with CAuth...");
                enrollWithCAuth();
            }
            
            if (spCertificate!=null){
                System.out.println("\n=== Certificate Ready ===");
                System.out.println("Subject: " + spCertificate.getSubjectX500Principal().getName());
                System.out.println("Valid from: " + spCertificate.getNotBefore());
                System.out.println("Valid until: " + spCertificate.getNotAfter());
                System.out.println("Issuer: " + spCertificate.getIssuerX500Principal().getName());
            }
            // Now start the TLS server for clients
            System.out.println("\n=== Starting SP Server ===");
            startServer();
            
        } catch (Exception e) {
            e.printStackTrace();
        }
    }
    
    /**
     * Check if we already have a certificate stored locally
     */
    private static boolean hasCertificate() {
        File keystoreFile = new File(SP_KEYSTORE_PATH);
        if (!keystoreFile.exists()) {
            return false;
        }
        
        try {
            KeyStore ks = KeyStore.getInstance("PKCS12");
            try (FileInputStream fis = new FileInputStream(SP_KEYSTORE_PATH)) {
                ks.load(fis, SP_KEYSTORE_PASSWORD.toCharArray());
            }
            return ks.containsAlias(SP_KEY_ALIAS);
        } catch (Exception e) {
            return false;
        }
    }
    
    /**
     * Load existing certificate and key pair from keystore
     */
    private static void loadExistingCertificate() throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (FileInputStream fis = new FileInputStream(SP_KEYSTORE_PATH)) {
            ks.load(fis, SP_KEYSTORE_PASSWORD.toCharArray());
        }
        
        spCertificate = (X509Certificate) ks.getCertificate(SP_KEY_ALIAS);
        PrivateKey privateKey = (PrivateKey) ks.getKey(SP_KEY_ALIAS, SP_KEYSTORE_PASSWORD.toCharArray());
        PublicKey publicKey = spCertificate.getPublicKey();
        spKeyPair = new KeyPair(publicKey, privateKey);
        
        // Check if certificate is still valid
        try {
            spCertificate.checkValidity();
        } catch (Exception e) {
            System.out.println("Warning: Certificate has expired or is not yet valid!");
        }
    }
    
    /**
     * Enroll with CAuth to get a signed certificate
     */
    private static void enrollWithCAuth() throws Exception {
        System.out.println("Step 1: Generating RSA key pair...");
        spKeyPair = generateKeyPair();
        System.out.println("Key pair generated successfully");
        
        System.out.println("\nStep 2: Creating Certificate Signing Request (CSR)...");
        PKCS10CertificationRequest csr = createCSR(spKeyPair);
        System.out.println("CSR created successfully");
        
        System.out.println("\nStep 3: Connecting to CAuth server...");
        X509Certificate[] certChain = requestCertificateFromCAuth(csr);
        spCertificate = certChain[0]; // The first cert is always the SP's own
        if (spCertificate==null)
            System.out.println("No certificate has been received, creating a fake certificate");
        else
            System.out.println("Certificate received from CAuth");
        
        System.out.println("\nStep 4: Storing certificate and private key...");
        storeCertificateAndKey(certChain);
        System.out.println("Credentials stored in " + SP_KEYSTORE_PATH);
        
    }
    
    /**
     * Generate RSA key pair
     */
    private static KeyPair generateKeyPair() throws Exception {
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
        keyGen.initialize(2048, new SecureRandom());
        return keyGen.generateKeyPair();
    }
    
    /**
     * Create a Certificate Signing Request (CSR)
     */
    private static PKCS10CertificationRequest createCSR(KeyPair keyPair) throws Exception {
        X500Name subject = new X500Name(
            "CN=ServiceProvider-" + System.currentTimeMillis() +
            ", O=Parking System" +
            ", OU=ServiceProvider" +
            ", C=BE"
        );
        
        JcaPKCS10CertificationRequestBuilder csrBuilder = 
            new JcaPKCS10CertificationRequestBuilder(subject, keyPair.getPublic());
        
        ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA")
            .build(keyPair.getPrivate());
        
        return csrBuilder.build(signer);
    }
    
    /**
     * Connect to CAuth and request certificate signing
     */
    private static X509Certificate[] requestCertificateFromCAuth(PKCS10CertificationRequest csr) 
            throws Exception {
        
        SSLContext sslContext = SSLContext.getInstance("TLS");
        sslContext.init(null, new javax.net.ssl.TrustManager[]{ new TrustAllManager() }, new SecureRandom());
        
        SSLSocketFactory factory = sslContext.getSocketFactory();
        SSLSocket socket = (SSLSocket) factory.createSocket(CAUTH_HOST, CAUTH_PORT);
        
        System.out.println("Connected to CAuth at " + CAUTH_HOST + ":" + CAUTH_PORT);
        
        try (PrintWriter writer = new PrintWriter(socket.getOutputStream(), true);
             BufferedReader reader = new BufferedReader(
                 new InputStreamReader(socket.getInputStream()))) {
            
            JSONObject request = new JSONObject();
            request.put("method", "signCSR");
            request.put("csr", java.util.Base64.getEncoder().encodeToString(csr.getEncoded()));
            
            System.out.println("Sending CSR to CAuth...");
            writer.println(request.toString());
            
            String response = reader.readLine();
            JSONObject jsonResponse = new JSONObject(response);
            
            System.out.println("Received response from CAuth");
            if (jsonResponse.getString("response").equals("Unknown method"))
                return new X509Certificate[] { null, null };

            // Parse certificates separately
            java.security.cert.CertificateFactory cf = 
                java.security.cert.CertificateFactory.getInstance("X.509");
                    
            // Parse the signed certificate
            String certB64 = jsonResponse.getString("certificate");
            byte[] certBytes = java.util.Base64.getDecoder().decode(certB64);
            X509Certificate spCert = (X509Certificate) cf.generateCertificate(
                new ByteArrayInputStream(certBytes)
            );

            // Parse CAUTH (intermediate) cert
            X509Certificate cauthCert = null;
            if (jsonResponse.has("caCertificate")) {
                String caB64 = jsonResponse.getString("caCertificate");
                byte[] caBytes = java.util.Base64.getDecoder().decode(caB64);
                cauthCert = (X509Certificate) cf.generateCertificate(
                    new ByteArrayInputStream(caBytes)
                );
                System.out.println("Received CAUTH certificate from CAuth.");
            }
            System.out.println("Certificate signed by CAuth!");
                    
            if (cauthCert != null) {
                return new X509Certificate[] { spCert, cauthCert };
            } else {
                return new X509Certificate[] { spCert };
            }
                
            } finally {
                socket.close();
            }
    }
    
    /**
     * Store the certificate and private key in a keystore
     */
    private static void storeCertificateAndKey(X509Certificate[] chain) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        
        File keystoreFile = new File(SP_KEYSTORE_PATH);
        if (keystoreFile.exists()) {
            try (FileInputStream fis = new FileInputStream(SP_KEYSTORE_PATH)) {
                ks.load(fis, SP_KEYSTORE_PASSWORD.toCharArray());
            }
        } else {
            ks.load(null, null);
        }

        // Store ONLY the end-entity certificate (chain[0])
        // Do NOT include intermediate/root certs - they're in the truststore
        System.out.println("Storing end-entity certificate only");
        if (chain[0] != null) {
            X509Certificate[] endEntityChain = new X509Certificate[] { chain[0] };
            System.out.println("  Subject: " + chain[0].getSubjectX500Principal().getName());
            ks.setKeyEntry(
                SP_KEY_ALIAS,
                spKeyPair.getPrivate(),
                SP_KEYSTORE_PASSWORD.toCharArray(),
                endEntityChain
            );
        }
        
        try (FileOutputStream fos = new FileOutputStream(SP_KEYSTORE_PATH)) {
            ks.store(fos, SP_KEYSTORE_PASSWORD.toCharArray());
        }
        System.out.println("Certificate stored in " + SP_KEYSTORE_PATH);
    }
    
    /**
     * Start TLS server to accept client connections
     */
    private static void startServer() throws Exception {
        // Load truststore (contains CAuth's root certificate for verifying HO certs)
        KeyStore trustStore = KeyStore.getInstance("PKCS12");
        try (FileInputStream fis = new FileInputStream(TRUSTSTORE_PATH)) {
            trustStore.load(fis, TRUSTSTORE_PASSWORD.toCharArray());
        }
        
        // Use TrustAllManager to accept client certificates from CO (validates cert validity without strict KeyUsage checks)
        javax.net.ssl.TrustManager[] trustAllManagers = new javax.net.ssl.TrustManager[] {
            new TrustAllManager()
        };
        
        // Load our keystore (contains our certificate and private key)
        KeyStore keyStore = KeyStore.getInstance("PKCS12");
        try (FileInputStream fis = new FileInputStream(SP_KEYSTORE_PATH)) {
            keyStore.load(fis, SP_KEYSTORE_PASSWORD.toCharArray());
        }
        
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(
            KeyManagerFactory.getDefaultAlgorithm()
        );
        kmf.init(keyStore, SP_KEYSTORE_PASSWORD.toCharArray());
        
        // Create SSL context with both key managers and trust managers
        sslContext = SSLContext.getInstance("TLS");
        sslContext.init(kmf.getKeyManagers(), trustAllManagers, null);
        
        // Create SSL server socket
        SSLServerSocketFactory factory = sslContext.getServerSocketFactory();
        SSLServerSocket serverSocket = (SSLServerSocket) factory.createServerSocket(SP_SERVER_PORT);
        
        // Require client authentication
        serverSocket.setNeedClientAuth(true);
        
        System.out.println("SP Server started on port " + SP_SERVER_PORT);
        System.out.println("Waiting for inbound connections...");
        
        // Create thread pool for handling clients
        ExecutorService executor = Executors.newCachedThreadPool();
        
        while (true) {
            SSLSocket clientSocket = (SSLSocket) serverSocket.accept();
            executor.submit(new ClientHandler(clientSocket));
        }
    }

    /**
     * Handler for client connections
     */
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

                // Force handshake to complete before accessing peer certificates
                clientSocket.startHandshake();
                // Get client certificate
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
                System.out.println("\n=== "+cn+" Connected ===");
                System.out.println("Client address: " + clientSocket.getRemoteSocketAddress());
                System.out.println("Client certificate: " + clientCerts[0].getSubjectX500Principal().getName());
                System.out.println("Certificate issuer: " + clientCerts[0].getIssuerX500Principal().getName());
                System.out.println("Cipher suite: " + clientSocket.getSession().getCipherSuite());
                System.out.println("Protocol: " + clientSocket.getSession().getProtocol());
                
                String inputLine;
                while ((inputLine = reader.readLine()) != null) {
                    try {
                        JSONObject request = new JSONObject(inputLine);
                        System.out.println("\nReceived from "+cn+": " + request.toString(2));
                        
                        String method = request.getString("method");
                        JSONObject response = new JSONObject();
                        
                        switch (method) {
                            case "hello" -> {
                                response.put("status", "success");
                                response.put("message", "Hello "+clientCerts[0].getSubjectX500Principal().getName()+"! Welcome to SP.");
                                response.put("timestamp", new Date().toString());
                            }
                            case "requestTokens" -> {
                                int x = request.optInt("count", 5); // x = number of tokens
                                JSONObject resp = new JSONObject();

                                try {
                                    if (spKeyPair == null || spKeyPair.getPrivate() == null) {
                                        resp.put("status", "error");
                                        resp.put("message", "SP has no private key available to sign tokens");
                                    } else {
                                        // Generate secret seed s
                                        byte[] s = new byte[32];
                                        java.security.SecureRandom sr = java.security.SecureRandom.getInstanceStrong();
                                        sr.nextBytes(s);
                                        
                                        // Generate hash chain: H(s), H(H(s)), ..., H^x(s)
                                        java.util.List<byte[]> hashChain = new java.util.ArrayList<>();
                                        byte[] current = s;
                                        
                                        java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
                                        for (int i = 0; i < x; i++) {
                                            current = md.digest(current);
                                            hashChain.add(java.util.Arrays.copyOf(current, current.length));
                                        }
                                        
                                        // H^x(s) is the last element of the hash chain
                                        byte[] hx = hashChain.get(x - 1);
                                        
                                        // Sign H^x(s) with SP's private key
                                        java.security.Signature signer = java.security.Signature.getInstance("SHA256withRSA");
                                        signer.initSign(spKeyPair.getPrivate());
                                        signer.update(hx);
                                        byte[] signatureOnHx = signer.sign();
                                        
                                        // Create unique chain ID
                                        String chainId = java.util.UUID.randomUUID().toString();
                                        
                                        // Store chain info in SP: we track the highest used hash
                                        // Initially, highest used is H^(x+1) (before any spending)
                                        // We'll store the chain for double-spend detection
                                        JSONObject chainInfo = new JSONObject();
                                        chainInfo.put("lowestUnusedIndex", x); // x means all tokens [1..x] are available
                                        chainInfo.put("signatureOnHx", java.util.Base64.getEncoder().encodeToString(signatureOnHx));
                                        issuedTokens.put(chainId, chainInfo.toString());
                                        
                                        // Return all tokens in the chain (H(s) to H^x(s))
                                        java.util.List<JSONObject> tokens = new java.util.ArrayList<>();
                                        for (int i = 0; i < x; i++) {
                                            JSONObject token = new JSONObject();
                                            token.put("chainId", chainId);
                                            token.put("index", i + 1); // H^1(s) has index 1, H^2(s) has index 2, etc.
                                            token.put("hashValue", java.util.Base64.getEncoder().encodeToString(hashChain.get(i)));
                                            tokens.add(token);
                                        }
                                        
                                        // Send all tokens plus signature on H^x(s) and the value x
                                        String spCertB64 = Base64.getEncoder().encodeToString(spCertificate.getEncoded());
                                        resp.put("status", "success");
                                        resp.put("chainId", chainId);
                                        resp.put("x", x);
                                        resp.put("signatureOnHx", java.util.Base64.getEncoder().encodeToString(signatureOnHx));
                                        resp.put("tokens", tokens);
                                        resp.put("spCertificate", spCertB64);
                                        
                                        System.out.println("Generated hash chain with " + x + " tokens");
                                    }
                                } catch (Exception e) {
                                    resp.put("status", "error");
                                    resp.put("message", e.getMessage());
                                    e.printStackTrace();
                                }

                                writer.println(resp.toString());
                                System.out.println("Sent response: " + resp.toString(2));
                                continue;
                            }
                            case "registerAvailability" -> {
                                JSONObject resp = new JSONObject();
                                try {
                                    String hoId = request.optString("hoId", "unknown");
                                    hoRegistry.put(hoId, request.toString());
                                    resp.put("status", "success");
                                    System.out.println("Registered availability for HO " + hoId);
                                } catch (Exception e) {
                                    resp.put("status", "error");
                                    resp.put("message", e.getMessage());
                                }
                                writer.println(resp.toString());
                                System.out.println("Sent response: " + resp.toString(2));
                                continue;
                            }
                            case "listAvailableSpots" -> {
                                String requestedLocation = request.optString("location", "").toLowerCase();
                                JSONObject resp = new JSONObject();
                                JSONArray spots = new JSONArray();
                                for (String hoId : hoRegistry.keySet()) {
                                    JSONObject entry = new JSONObject(hoRegistry.get(hoId));
                                    String hoLocation = entry.optString("location", "").toLowerCase();
                                    if (!requestedLocation.isEmpty() && !hoLocation.contains(requestedLocation)) {
                                        continue;
                                    }
                                    JSONArray hoSpots = entry.optJSONArray("spots");
                                    if (hoSpots != null) {
                                        for (int i = 0; i < hoSpots.length(); i++) {
                                            JSONObject spot = hoSpots.getJSONObject(i);
                                            JSONObject out = new JSONObject(spot.toString());
                                            out.put("hoId", hoId);
                                            out.put("hoHost", entry.optString("host", ""));
                                            out.put("hoPort", entry.optInt("port", 8445));
                                            out.put("hoCertificate", entry.optString("hoCertificate", ""));
                                            out.put("location", entry.optString("location", ""));
                                            spots.put(out);
                                        }
                                    }
                                }
                                resp.put("status", "success");
                                resp.put("spots", spots);
                                writer.println(resp.toString());
                                System.out.println("Sent response: " + resp.toString(2));
                                continue;
                            }
                            case "updateSpotAvailability" -> {
                                JSONObject resp = new JSONObject();
                                try {
                                    String hoId = request.optString("hoId", "unknown");
                                    String spotId = request.optString("spotId", "");
                                    boolean available = request.optBoolean("available", true);
                                    
                                    if (hoRegistry.containsKey(hoId)) {
                                        JSONObject entry = new JSONObject(hoRegistry.get(hoId));
                                        JSONArray hoSpots = entry.optJSONArray("spots");
                                        
                                        if (hoSpots != null) {
                                            // Remove the spot if it's no longer available
                                            if (!available) {
                                                for (int i = 0; i < hoSpots.length(); i++) {
                                                    JSONObject spot = hoSpots.getJSONObject(i);
                                                    if (spot.optString("id", "").equals(spotId)) {
                                                        hoSpots.remove(i);
                                                        System.out.println("Removed spot " + spotId + " from HO " + hoId + " registry");
                                                        break;
                                                    }
                                                }
                                                entry.put("spots", hoSpots);
                                                hoRegistry.put(hoId, entry.toString());
                                            }
                                        }
                                        resp.put("status", "success");
                                        resp.put("message", "Spot availability updated");
                                    } else {
                                        resp.put("status", "error");
                                        resp.put("message", "HO not found in registry");
                                    }
                                } catch (Exception e) {
                                    resp.put("status", "error");
                                    resp.put("message", e.getMessage());
                                    e.printStackTrace();
                                }
                                writer.println(resp.toString());
                                System.out.println("Sent response: " + resp.toString(2));
                                continue;
                            }
                            case "verifyToken" -> {
                                // Verification of payment tokens by SP (double spending)
                                String chainId = request.optString("chainId", null);
                                int y = request.optInt("y", 0); // y tokens being spent
                                int remainingTokens = request.optInt("remainingZ", 0); // z-y tokens left
                                String signatureOnHxB64 = request.optString("signatureOnHx", null);
                                JSONArray tokenArray = request.optJSONArray("spendTokens", null); // y tokens being spent
                                int x = request.optInt("x", 0); // original x
                                
                                JSONObject resp = new JSONObject();
                                try {
                                    if (chainId == null || !issuedTokens.containsKey(chainId)) {
                                        resp.put("status", "invalid");
                                        resp.put("message", "Unknown chain ID or chain not found");
                                    } else {
                                        // Get the chain info we stored when generating tokens
                                        JSONObject chainInfo = new JSONObject(issuedTokens.get(chainId).toString());
                                        int lowestUnusedIndex = chainInfo.getInt("lowestUnusedIndex");
                                        
                                        // Double-spend check: if tokens being spent overlap with what we've already accepted
                                        // lowestUnusedIndex tracks the lowest token index that hasn't been spent yet
                                        // If we're trying to spend index (x - remainingTokens + 1) to (x - remainingTokens + y)
                                        // and lowestUnusedIndex <= (x - remainingTokens), we've already spent these tokens
                                        
                                        // For this simplified version, check if we're trying to spend indices we've already marked as spent
                                        int lowestIndexBeingSpent = x - remainingTokens + 1; // The lowest token index in this transaction
                                        
                                        // Verify each token in the chain
                                        boolean allValid = true;
                                        java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
                                        
                                        if (tokenArray != null && tokenArray.length() == y) {
                                            // Verify the chain: H(H^(z-y+1)) should equal H^(z-y+2)
                                            for (int i = 0; i < y - 1; i++) {
                                                byte[] currentHash = java.util.Base64.getDecoder().decode(
                                                    tokenArray.getJSONObject(i).getString("hashValue")
                                                );
                                                byte[] nextHash = java.util.Base64.getDecoder().decode(
                                                    tokenArray.getJSONObject(i + 1).getString("hashValue")
                                                );
                                                
                                                byte[] computed = md.digest(currentHash);
                                                if (!java.util.Arrays.equals(computed, nextHash)) {
                                                    allValid = false;
                                                    System.out.println("Hash chain verification failed at index " + i);
                                                    break;
                                                }
                                            }
                                        } else {
                                            allValid = false;
                                            resp.put("message", "Token array format error");
                                        }
                                        
                                        if (allValid) {
                                            // Check: recompute H^x from the lowest token
                                            if (tokenArray != null && tokenArray.length() > 0) {
                                                byte[] lowestToken = java.util.Base64.getDecoder().decode(
                                                    tokenArray.getJSONObject(0).getString("hashValue")
                                                );
                                                
                                                // Compute H^x by applying hash (x-z) times to H^(z-y+1)
                                                byte[] computed = lowestToken;
                                                int timesToHash = x - remainingTokens;
                                                for (int i = 0; i < timesToHash; i++) {
                                                    computed = md.digest(computed);
                                                }
                                                
                                                // Verify signature on computed H^x
                                                java.security.Signature verifier = java.security.Signature.getInstance("SHA256withRSA");
                                                java.security.PublicKey pub = spCertificate.getPublicKey();
                                                verifier.initVerify(pub);
                                                verifier.update(computed);
                                                
                                                byte[] sigOnHx = java.util.Base64.getDecoder().decode(signatureOnHxB64);
                                                if (verifier.verify(sigOnHx)) {
                                                    // Double-spend check: no overlap with previous spending
                                                    // If lowestUnusedIndex <= lowestIndexBeingSpent, we've already spent these tokens
                                                    if (lowestUnusedIndex <= lowestIndexBeingSpent) {
                                                        resp.put("status", "doublespend");
                                                        resp.put("message", "Double spending detected");
                                                        System.out.println("✗ DOUBLE SPEND DETECTED: Chain " + chainId + " reused");
                                                    } else {
                                                        // Success: update lowest unused index
                                                        // After spending, the next available token is at lowestIndexBeingSpent - y
                                                        chainInfo.put("lowestUnusedIndex", x - remainingTokens);
                                                        issuedTokens.put(chainId, chainInfo.toString());
                                                        resp.put("status", "valid");
                                                        resp.put("credited", y);
                                                        System.out.println("✓ Token verification successful for chain " + chainId);
                                                    }
                                                } else {
                                                    resp.put("status", "invalid");
                                                    resp.put("message", "Signature verification failed");
                                                }
                                            }
                                        } else {
                                            resp.put("status", "invalid");
                                            resp.put("message", "Hash chain verification failed");
                                        }
                                    }
                                } catch (Exception e) {
                                    resp.put("status", "error");
                                    resp.put("message", e.getMessage());
                                    e.printStackTrace();
                                }
                                writer.println(resp.toString());
                                System.out.println("Sent response: " + resp.toString(2));
                                continue;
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
                    System.out.println("\n"+cn+" disconnected");
                } catch (Exception e) {
                    System.err.println("Error closing socket: " + e.getMessage());
                }
            }
        }
    }
}
