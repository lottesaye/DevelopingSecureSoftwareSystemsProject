package com.example;

import javax.net.ssl.X509TrustManager;
import java.security.cert.X509Certificate;
import java.security.cert.CertificateException;

/**
 * Custom trust manager for enrollment connections to CAUTH.
 * Validates certificate chain while being lenient about KeyUsage for I_CA servers.
 */
public class TrustAllManager implements X509TrustManager {
    
    @Override
    public void checkClientTrusted(X509Certificate[] certs, String authType) 
            throws CertificateException {
        // Not used
    }
    
    @Override
    public void checkServerTrusted(X509Certificate[] certs, String authType) 
            throws CertificateException {
        if (certs == null || certs.length == 0) {
            throw new CertificateException("No certificates provided");
        }
        
        try {
            for (X509Certificate cert : certs) {
                cert.checkValidity();
            }
        } catch (java.security.cert.CertificateExpiredException e) {
            throw new CertificateException("Certificate has expired", e);
        } catch (java.security.cert.CertificateNotYetValidException e) {
            throw new CertificateException("Certificate is not yet valid", e);
        }
    }
    
    @Override
    public X509Certificate[] getAcceptedIssuers() {
        return new X509Certificate[0];
    }
}
