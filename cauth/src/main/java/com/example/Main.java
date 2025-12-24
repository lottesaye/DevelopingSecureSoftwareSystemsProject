package com.example;

import java.io.BufferedReader;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.PrintWriter;
import java.security.KeyStore;
import java.security.Security;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLServerSocketFactory;
import javax.net.ssl.SSLSocket;

import org.json.JSONObject;
import java.math.BigInteger;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.Date;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequest;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.ExtensionsGenerator;

public class Main {
    private static final int PORT = 8443;
    private static final String KEYSTORE_PATH = "./keystore.p12"; // Changed from truststore
    private static final String KEYSTORE_PASSWORD = "serverpassword";
    private static final String ROOT_CA_ALIAS = "root_ca";
    private static KeyStore keyStore;

    static {
        // Register Bouncy Castle as a static security provider if not already present
        if (Security.getProvider("BC") == null) {
            Security.addProvider(new org.bouncycastle.jce.provider.BouncyCastleProvider());
            System.out.println("BouncyCastle provider added");
        }
    }

    public static void main(String[] args) {
        try {
            System.out.println("Loading keystore: "+KEYSTORE_PATH);
            // Load the keystore (server's private key and certificate)
            keyStore = KeyStore.getInstance("PKCS12");
            try (FileInputStream fis = new FileInputStream(KEYSTORE_PATH)) {
                keyStore.load(fis, KEYSTORE_PASSWORD.toCharArray());
            }

            // Create KeyManagerFactory for server certificate
            KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            kmf.init(keyStore, KEYSTORE_PASSWORD.toCharArray());

            // Create SSL context with server certificate
            SSLContext sslContext = SSLContext.getInstance("TLS");
            sslContext.init(kmf.getKeyManagers(), null, null); // No trust managers needed

            // Create SSL server socket
            SSLServerSocketFactory factory = sslContext.getServerSocketFactory();
            SSLServerSocket serverSocket = (SSLServerSocket) factory.createServerSocket(PORT);
            serverSocket.setNeedClientAuth(false);
            serverSocket.setWantClientAuth(false);

            System.out.println("TLS Server started on port " + PORT);

            // Create thread pool for handling clients
            ExecutorService executor = Executors.newCachedThreadPool();

            while (true) {
                SSLSocket clientSocket = (SSLSocket) serverSocket.accept();
                executor.submit(new ClientHandler(clientSocket));
            }

        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    static class ClientHandler implements Runnable {
        private SSLSocket clientSocket;

        public ClientHandler(SSLSocket clientSocket) {
            this.clientSocket = clientSocket;
        }

        @Override
        public void run() {
            try (BufferedReader reader = new BufferedReader(new InputStreamReader(clientSocket.getInputStream()));
                    PrintWriter writer = new PrintWriter(clientSocket.getOutputStream(), true)) {

                System.out.println("Client connected: " + clientSocket.getRemoteSocketAddress());

                String inputLine;
                StringBuilder jsonBuffer = new StringBuilder();

                while ((inputLine = reader.readLine()) != null) {
                    jsonBuffer.append(inputLine);

                    // Try to parse the accumulated data as JSON
                    try {
                        JSONObject jsonRequest = new JSONObject(jsonBuffer.toString());
                        System.out.println("Received JSON: " + jsonRequest.toString(2));

                        switch (jsonRequest.get("method").toString()) {
                            case "test" -> {
                                // Handle registration logic here
                                System.out.println("test method invoked");
                                JSONObject responseJson = new JSONObject();
                                responseJson.put("response", "Test method executed");
                                writer.write(responseJson.toString() + "\n");
                                writer.flush();
                            }
                            case "signCSR" -> {
                                System.out.println("signCSR method invoked");
                                try {
                                    String csrB64 = jsonRequest.getString("csr");
                                    byte[] csrBytes = java.util.Base64.getDecoder().decode(csrB64);
                                    PKCS10CertificationRequest csr = new PKCS10CertificationRequest(csrBytes);

                                    // Issuer = CAUTH server certificate (intermediate CA)
                                    X509Certificate cauthCert = (X509Certificate) keyStore.getCertificate("cauth_server");
                                    X509Certificate rootCert = (X509Certificate) keyStore.getCertificate(ROOT_CA_ALIAS);
                                    if (cauthCert == null) {
                                        throw new RuntimeException("cauth_server certificate not found in keystore");
                                    }
                                    X500Name issuer = new X500Name(cauthCert.getSubjectX500Principal().getName());
                                    X500Name subject = csr.getSubject();

                                    // Get public key from CSR
                                    PublicKey reqPub = new JcaPKCS10CertificationRequest(csr).getPublicKey();

                                    // Serial and validity
                                    BigInteger serial = new BigInteger(64, new SecureRandom());
                                    long days = 3650L;
                                    Date notBefore = new Date();
                                    Date notAfter = new Date(System.currentTimeMillis() + days * 24 * 60 * 60 * 1000);

                                    JcaX509v3CertificateBuilder certBuilder = new JcaX509v3CertificateBuilder(
                                            issuer,
                                            serial,
                                            notBefore,
                                            notAfter,
                                            subject,
                                            reqPub
                                    );

                                    // Extensions: end-entity
                                    certBuilder.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
                                    certBuilder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature | KeyUsage.keyEncipherment));

                                    // Get signing key of CAUTH
                                    PrivateKey caPriv = (PrivateKey) keyStore.getKey("cauth_server", KEYSTORE_PASSWORD.toCharArray());
                                    if (caPriv == null) {
                                        // fallback to first private key we can find
                                        java.util.Enumeration<String> aliases = keyStore.aliases();
                                        while (aliases.hasMoreElements() && caPriv == null) {
                                            String a = aliases.nextElement();
                                            if (keyStore.isKeyEntry(a)) {
                                                caPriv = (PrivateKey) keyStore.getKey(a, KEYSTORE_PASSWORD.toCharArray());
                                            }
                                        }
                                    }

                                    ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA").setProvider("BC").build(caPriv);
                                    org.bouncycastle.cert.X509CertificateHolder holder = certBuilder.build(signer);
                                    X509Certificate issued = new JcaX509CertificateConverter().setProvider("BC").getCertificate(holder);

                                    String certOut = java.util.Base64.getEncoder().encodeToString(issued.getEncoded());
                                    String cauthOut = java.util.Base64.getEncoder().encodeToString(cauthCert.getEncoded());

                                    JSONObject responseJson = new JSONObject();
                                    responseJson.put("response", "success");
                                    responseJson.put("certificate", certOut);
                                    responseJson.put("caCertificate", cauthOut);
                                    // Note: Root cert is not needed here - it's already in client truststore
                                    writer.write(responseJson.toString() + "\n");
                                    writer.flush();
                                } catch (Exception e) {
                                    e.printStackTrace();
                                    JSONObject responseJson = new JSONObject();
                                    responseJson.put("response", "error");
                                    responseJson.put("message", e.getMessage());
                                    writer.write(responseJson.toString() + "\n");
                                    writer.flush();
                                }
                            }
                            default -> {
                                System.out.println("Unknown method: " + jsonRequest.get("method"));
                                JSONObject responseJson = new JSONObject();
                                responseJson.put("response", "Unknown method");
                                writer.write(responseJson.toString() + "\n");
                                writer.flush();
                            }
                        }

                        // Reset buffer for next JSON object
                        jsonBuffer.setLength(0);

                    } catch (Exception e) {
                        // Not a complete JSON yet, continue reading
                        continue;
                    }
                }

            } catch (IOException e) {
                System.err.println("Error handling client: " + e.getMessage());
            } finally {
                try {
                    clientSocket.close();
                    System.out.println("Client disconnected");
                } catch (IOException e) {
                    System.err.println("Error closing client socket: " + e.getMessage());
                }
            }
        }
    }
}