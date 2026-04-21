package com.example.filetranferproject;

import android.content.Context;
import android.util.Base64;
import android.util.Log;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.URL;
import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.math.BigInteger;
import java.util.Arrays;
import javax.security.auth.x500.X500Principal;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

/**
 * SLDS AuthManager — handles crypto operations and CA registration for the Android device.
 *
 * Key files stored in {@link Context#getFilesDir()}:
 *   device_key.pem   — RSA-2048 private key (PKCS#8 PEM)
 *   device_cert.pem  — Signed X.509 device certificate (PEM)
 *   ca_cert.pem      — CA certificate (PEM)
 */
public class AuthManager {

    private static final String TAG = "AuthManager";

    private static final String KEY_FILE  = "device_key.pem";
    private static final String CERT_FILE = "device_cert.pem";
    private static final String CA_FILE   = "ca_cert.pem";

    private final Context context;

    private PrivateKey    privateKey;
    private PublicKey     publicKey;
    private X509Certificate deviceCert;
    private X509Certificate caCert;

    public AuthManager(Context context) {
        this.context = context;
    }

    // -------------------------------------------------------------------------
    // Registration
    // -------------------------------------------------------------------------

    /**
     * Loads an existing key pair + certs, or generates a new RSA-2048 key pair
     * and registers with the CA server.
     *
     * @return true on success
     */
    /**
     * Loads existing CA cert and device cert from disk without any network calls.
     * @return true if both certs are present and loadable.
     */
    public boolean loadExistingCerts() {
        try {
            loadOrGenerateKeyPair();
        } catch (Exception e) {
            Log.w(TAG, "loadExistingCerts: key pair not loaded: " + e.getMessage());
        }
        return loadCaCertFromDisk() && loadDeviceCert();
    }

    public boolean register(String caHost) {
        try {
            loadOrGenerateKeyPair();

            // Always fetch fresh CA cert on each registration (PC may have new cert from updated CA)
            Log.i(TAG, "Fetching fresh CA certificate from server...");
            if (!fetchCaCert(caHost)) {
                Log.e(TAG, "Failed to fetch CA certificate");
                return false;
            }

            // Check if device cert is still valid
            if (loadDeviceCert()) {
                try {
                    deviceCert.checkValidity();
                    deviceCert.verify(caCert.getPublicKey());
                    // Check if certificate is expired
                    if (!isCertificateExpired(deviceCert)) {
                        Log.i(TAG, "Existing device cert is valid, skipping re-registration");
                        Log.i(TAG, "Certificate valid until: " + deviceCert.getNotAfter());
                        return true;
                    } else {
                        Log.w(TAG, "Device certificate has expired — re-registering");
                        Log.i(TAG, "Cert expiry date: " + deviceCert.getNotAfter());
                        deleteExpiredCertificates();
                    }
                } catch (Exception e) {
                    Log.w(TAG, "Existing cert invalid or expired, re-registering");
                }
            }

            // Device cert missing or invalid — fetch fresh CA cert (already done above) and register
            if (!fetchCaCert(caHost)) {
                Log.e(TAG, "Failed to fetch CA certificate");
                return false;
            }

            // Build CSR
            String deviceId = "Android-" + android.os.Build.MODEL.replaceAll("\\s+", "-");
            byte[] csrDer = buildPkcs10Csr(deviceId, publicKey, privateKey);
            String csrPem = derToPem(csrDer, "CERTIFICATE REQUEST");

            // POST to /register
            String certPem = postRegister(caHost, csrPem, deviceId);
            if (certPem == null) {
                Log.e(TAG, "CA registration failed");
                return false;
            }

            // Save device cert
            writeFile(CERT_FILE, certPem.getBytes());

            // Load device cert into memory
            loadDeviceCert();

            Log.i(TAG, "CA registration successful");
            return true;

        } catch (Exception e) {
            Log.e(TAG, "register() failed", e);
            return false;
        }
    }

    private void loadOrGenerateKeyPair() throws Exception {
        File keyFile = new File(context.getFilesDir(), KEY_FILE);
        if (keyFile.exists()) {
            byte[] pemBytes = readFile(KEY_FILE);
            String pem = new String(pemBytes);
            byte[] der = pemToDer(pem, "PRIVATE KEY");
            KeyFactory kf = KeyFactory.getInstance("RSA");
            privateKey = kf.generatePrivate(new PKCS8EncodedKeySpec(der));

            // Derive public key from private key.
            // Android's Conscrypt provider returns OpenSSLRSAPrivateKey which implements RSAKey
            // but NOT RSAPrivateCrtKey, so we must handle both cases.
            if (privateKey instanceof java.security.interfaces.RSAPrivateCrtKey) {
                java.security.interfaces.RSAPrivateCrtKey crtKey =
                        (java.security.interfaces.RSAPrivateCrtKey) privateKey;
                publicKey = kf.generatePublic(new java.security.spec.RSAPublicKeySpec(
                        crtKey.getModulus(), crtKey.getPublicExponent()));
            } else {
                // Conscrypt path: RSAKey gives us modulus; public exponent is always 65537
                java.security.interfaces.RSAKey rsaKey = (java.security.interfaces.RSAKey) privateKey;
                publicKey = kf.generatePublic(new java.security.spec.RSAPublicKeySpec(
                        rsaKey.getModulus(), java.math.BigInteger.valueOf(65537)));
            }
            Log.i(TAG, "Loaded existing RSA key pair from " + keyFile.getAbsolutePath());
        } else {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
            kpg.initialize(2048);
            java.security.KeyPair kp = kpg.generateKeyPair();
            privateKey = kp.getPrivate();
            publicKey  = kp.getPublic();

            // Save private key as PKCS#8 PEM
            String keyPem = derToPem(privateKey.getEncoded(), "PRIVATE KEY");
            writeFile(KEY_FILE, keyPem.getBytes());
            Log.i(TAG, "Generated new RSA-2048 key pair");
        }
    }

    private boolean fetchCaCert(String caHost) {
        try {
            String response = httpsGet("https://" + caHost + ":8443/ca-cert");
            if (response == null || !response.contains("BEGIN CERTIFICATE")) {
                return false;
            }
            writeFile(CA_FILE, response.getBytes());
            caCert = parseCertPem(response.getBytes());
            return caCert != null;
        } catch (Exception e) {
            Log.e(TAG, "fetchCaCert failed", e);
            return false;
        }
    }

    private boolean loadDeviceCert() {
        try {
            File certFile = new File(context.getFilesDir(), CERT_FILE);
            if (!certFile.exists()) return false;
            byte[] certBytes = readFile(CERT_FILE);
            deviceCert = parseCertPem(certBytes);
            return deviceCert != null;
        } catch (Exception e) {
            return false;
        }
    }

    /** Check if a certificate is expired. */
    private boolean isCertificateExpired(X509Certificate cert) {
        try {
            cert.checkValidity();
            return false; // Certificate is valid
        } catch (Exception e) {
            Log.w(TAG, "Certificate is expired: " + e.getMessage());
            return true;
        }
    }

    /** Delete expired certificate files so they can be re-registered. */
    private void deleteExpiredCertificates() {
        try {
            File keyFile  = new File(context.getFilesDir(), KEY_FILE);
            File certFile = new File(context.getFilesDir(), CERT_FILE);
            File caFile   = new File(context.getFilesDir(), CA_FILE);

            if (keyFile.exists()) keyFile.delete();
            if (certFile.exists()) certFile.delete();
            if (caFile.exists()) caFile.delete();

            Log.i(TAG, "Expired certificate files deleted");
        } catch (Exception e) {
            Log.e(TAG, "Error deleting cert files", e);
        }
    }

    private String postRegister(String caHost, String csrPem, String deviceId) {
        try {
            // Escape PEM newlines for JSON
            String escapedCsr = csrPem.replace("\n", "\\n").replace("\r", "");
            String json = "{\"csr\":\"" + escapedCsr + "\",\"device_id\":\"" + deviceId + "\"}";

            String response = httpsPost("https://" + caHost + ":8443/register",
                    json, "application/json");
            if (response == null) return null;

            // Parse JSON: extract "certificate" value
            int idx = response.indexOf("\"certificate\"");
            if (idx < 0) return null;
            int start = response.indexOf('"', idx + "\"certificate\"".length() + 1) + 1;
            int end = findJsonStringEnd(response, start);
            if (end < 0) return null;

            String certEscaped = response.substring(start, end);
            // Unescape JSON string
            return certEscaped.replace("\\n", "\n").replace("\\r", "").replace("\\\\", "\\");

        } catch (Exception e) {
            Log.e(TAG, "postRegister failed", e);
            return null;
        }
    }

    /** Find the end of a JSON string starting after the opening quote. */
    private int findJsonStringEnd(String s, int start) {
        for (int i = start; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\\') { i++; continue; }
            if (c == '"')  { return i; }
        }
        return -1;
    }

    // -------------------------------------------------------------------------
    // Crypto operations
    // -------------------------------------------------------------------------

    /**
     * Encrypts {@code data} using this device's RSA private key with PKCS#1 v1.5.
     * Uses BouncyCastle provider which supports "encrypt with private key".
     */
    public byte[] privateKeyEncrypt(byte[] data) throws Exception {
        Cipher cipher = Cipher.getInstance("RSA/ECB/PKCS1Padding", "BC");
        cipher.init(Cipher.ENCRYPT_MODE, privateKey);
        return cipher.doFinal(data);
    }

    /**
     * Recovers the plaintext from data produced by the remote side's RSA private-key
     * "encrypt" (OpenSSL RSA_private_encrypt / PKCS#1 type-1 / signature padding).
     *
     * Uses BigInteger.modPow() directly (data^e mod n) to avoid JCE provider differences:
     * BC's PKCS1Padding in DECRYPT_MODE validates for type-2 padding and throws
     * BadPaddingException on the type-1 block produced by RSA_private_encrypt.
     */
    public byte[] publicKeyDecrypt(byte[] data, PublicKey pk) throws Exception {
        java.security.interfaces.RSAPublicKey rsaPub = (java.security.interfaces.RSAPublicKey) pk;
        BigInteger n = rsaPub.getModulus();
        BigInteger e = rsaPub.getPublicExponent();
        int keyLen = (n.bitLength() + 7) / 8; // 256 for RSA-2048

        // --- Debug: log modulus, exponent, data hash for cross-check with PC ---
        {
            byte[] modBuf = n.toByteArray();
            int ms = (modBuf.length > 0 && modBuf[0] == 0) ? 1 : 0;
            StringBuilder modHex = new StringBuilder();
            for (int i = ms; i < Math.min(ms + 16, modBuf.length); i++)
                modHex.append(String.format("%02X ", modBuf[i] & 0xFF));
            Log.i(TAG, "publicKeyDecrypt: PC pubKey modulus first 16: " + modHex.toString().trim()
                    + " (total modulus bytes=" + (modBuf.length - ms) + ")");
            Log.i(TAG, "publicKeyDecrypt: public exponent e = " + e.toString());
            StringBuilder dataHex = new StringBuilder();
            for (int i = 0; i < Math.min(16, data.length); i++)
                dataHex.append(String.format("%02X ", data[i] & 0xFF));
            Log.i(TAG, "publicKeyDecrypt: input encrypted data first 16: " + dataHex.toString().trim()
                    + " (total " + data.length + " bytes)");
            try {
                MessageDigest sha = MessageDigest.getInstance("SHA-256");
                byte[] hash = sha.digest(data);
                StringBuilder hashHex = new StringBuilder();
                for (byte b : hash) hashHex.append(String.format("%02x", b & 0xFF));
                Log.i(TAG, "publicKeyDecrypt: SHA-256 of encrypted data: " + hashHex);
            } catch (Exception ignored) {}
        }

        // Use BC provider's raw RSA cipher (ENCRYPT_MODE + PublicKey) to compute data^e mod n.
        // This undoes RSA_private_encrypt: encrypted = pad^d mod n  →  encrypted^e mod n = pad.
        // We use ENCRYPT_MODE because BC maps: ENCRYPT_MODE+PublicKey → x^e mod n (public op).
        // The BigInteger approach (new BigInteger(1,data).modPow(e,n)) is mathematically identical
        // but BC's implementation is more robustly tested and avoids any subtle normalization bugs.
        byte[] raw;
        try {
            Cipher rsaCipher = Cipher.getInstance("RSA/ECB/NoPadding", "BC");
            rsaCipher.init(Cipher.ENCRYPT_MODE, pk);
            raw = rsaCipher.doFinal(data);
            // BC may return fewer than keyLen bytes if the leading bytes are zero; pad left.
            if (raw.length < keyLen) {
                byte[] padded = new byte[keyLen];
                System.arraycopy(raw, 0, padded, keyLen - raw.length, raw.length);
                raw = padded;
            }
            Log.i(TAG, "publicKeyDecrypt: BC Cipher raw result first 4: "
                    + String.format("%02X %02X %02X %02X",
                            raw[0] & 0xFF, raw[1] & 0xFF, raw[2] & 0xFF, raw[3] & 0xFF));
        } catch (Exception cipherEx) {
            Log.w(TAG, "publicKeyDecrypt: BC Cipher failed (" + cipherEx.getMessage()
                    + "), falling back to BigInteger");
            // Fallback: raw BigInteger modPow
            BigInteger c = new BigInteger(1, data);
            BigInteger m = c.modPow(e, n);
            String hex = m.toString(16);
            Log.i(TAG, "publicKeyDecrypt: BigInteger fallback raw hex start = "
                    + hex.substring(0, Math.min(16, hex.length())) + "...");
            byte[] mBytes = m.toByteArray();
            raw = new byte[keyLen];
            if (mBytes.length <= keyLen) {
                System.arraycopy(mBytes, 0, raw, keyLen - mBytes.length, mBytes.length);
            } else {
                System.arraycopy(mBytes, mBytes.length - keyLen, raw, 0, keyLen);
            }
        }

        return unpadPkcs1Type1(raw);
    }

    /**
     * Strips PKCS#1 type-1 padding: 0x00 | 0x01 | [0xFF...PS] | 0x00 | message.
     * Throws with a descriptive message if the structure is invalid.
     */
    private static byte[] unpadPkcs1Type1(byte[] raw) throws Exception {
        if (raw.length < 11 || (raw[0] & 0xFF) != 0x00 || (raw[1] & 0xFF) != 0x01) {
            StringBuilder sb = new StringBuilder();
            for (int j = 0; j < Math.min(8, raw.length); j++)
                sb.append(String.format("%02X ", raw[j] & 0xFF));
            throw new Exception("PKCS#1 type-1 check failed: first 8 bytes=" + sb.toString().trim()
                    + " raw.length=" + raw.length);
        }
        int i = 2;
        while (i < raw.length && (raw[i] & 0xFF) == 0xFF) i++;
        if (i >= raw.length || (raw[i] & 0xFF) != 0x00) {
            throw new Exception("PKCS#1 type-1: no 0x00 separator, stopped at index " + i);
        }
        return Arrays.copyOfRange(raw, i + 1, raw.length);
    }

    /**
     * Verifies that {@code cert} was signed by the CA.
     */
    public boolean verifyCertAgainstCA(X509Certificate cert) {
        try {
            if (caCert == null) {
                Log.e(TAG, "verifyCertAgainstCA: caCert is null!");
                return false;
            }

            Log.i(TAG, "Verifying cert: " + cert.getSubjectDN());
            Log.i(TAG, "Using CA cert: " + caCert.getSubjectDN());
            Log.i(TAG, "CA cert issuer: " + caCert.getIssuerDN());

            // Log CA cert public key modulus first 16 bytes
            if (caCert.getPublicKey() instanceof java.security.interfaces.RSAPublicKey) {
                java.security.interfaces.RSAPublicKey rsa =
                    (java.security.interfaces.RSAPublicKey) caCert.getPublicKey();
                byte[] modBuf = rsa.getModulus().toByteArray();
                int ms = (modBuf.length > 0 && modBuf[0] == 0) ? 1 : 0;
                byte[] logBuf = Arrays.copyOfRange(modBuf, ms, Math.min(ms + 16, modBuf.length));
                StringBuilder sb = new StringBuilder();
                for (byte b : logBuf) sb.append(String.format("%02X ", b & 0xFF));
                Log.i(TAG, "CA cert pubKey modulus first 16: " + sb.toString());
            }

            cert.verify(caCert.getPublicKey());
            return true;
        } catch (Exception e) {
            Log.e(TAG, "Certificate verification failed: " + e.getClass().getSimpleName() + " - " + e.getMessage());
            return false;
        }
    }

    /**
     * Generates a 32-byte AES-256 session key and stores it internally.
     *
     * @return raw 32-byte key material
     */
    public byte[] generateSessionKey() throws Exception {
        KeyGenerator kg = KeyGenerator.getInstance("AES");
        kg.init(256);
        SecretKey key = kg.generateKey();
        return key.getEncoded();
    }

    /**
     * RSA-OAEP (SHA-256) encrypts {@code sessionKey} with {@code pcPub}.
     *
     * @return 256-byte ciphertext
     */
    public byte[] encryptSessionKeyForPC(PublicKey pcPub, byte[] sessionKey) throws Exception {
        Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        cipher.init(Cipher.ENCRYPT_MODE, pcPub);
        return cipher.doFinal(sessionKey);
    }

    /**
     * Encrypts {@code plaintext} with AES-256-GCM using {@code key}.
     *
     * @return IV(12) || ciphertext || GCM-tag(16)
     */
    public byte[] aesGcmEncrypt(byte[] plaintext, byte[] key) throws Exception {
        byte[] iv = new byte[12];
        new SecureRandom().nextBytes(iv);

        SecretKeySpec keySpec = new SecretKeySpec(key, "AES");
        GCMParameterSpec gcmSpec = new GCMParameterSpec(128, iv); // 128-bit tag

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, keySpec, gcmSpec);
        byte[] encrypted = cipher.doFinal(plaintext); // ciphertext + 16-byte tag appended

        byte[] result = new byte[12 + encrypted.length];
        System.arraycopy(iv, 0, result, 0, 12);
        System.arraycopy(encrypted, 0, result, 12, encrypted.length);
        return result;
    }

    // -------------------------------------------------------------------------
    // Certificate / key access
    // -------------------------------------------------------------------------

    public byte[] getDeviceCertDer() throws Exception {
        return deviceCert.getEncoded();
    }

    public PublicKey getDevicePublicKey() {
        return publicKey;
    }

    public X509Certificate getDeviceCert() {
        return deviceCert;
    }

    public X509Certificate getCaCert() {
        return caCert;
    }

    /**
     * Load the CA cert from disk into memory (call after register succeeds).
     */
    public boolean loadCaCertFromDisk() {
        try {
            byte[] pem = readFile(CA_FILE);
            if (pem == null) return false;
            caCert = parseCertPem(pem);
            return caCert != null;
        } catch (Exception e) {
            return false;
        }
    }

    // -------------------------------------------------------------------------
    // CSR builder (manual ASN.1 DER — no external BouncyCastle library needed)
    // -------------------------------------------------------------------------

    /**
     * Builds a minimal PKCS#10 CSR (DER) for the given CN using SHA256withRSA.
     */
    private byte[] buildPkcs10Csr(String cn, PublicKey pub, PrivateKey priv) throws Exception {
        // INTEGER { 0 }  (version v1)
        byte[] version = new byte[]{0x02, 0x01, 0x00};

        // Subject: X.500 Name — use X500Principal which returns correct DER
        X500Principal subject = new X500Principal("CN=" + cn);
        byte[] subjectDer = subject.getEncoded();

        // SubjectPublicKeyInfo — JCE getEncoded() returns DER for RSA keys
        byte[] spkiDer = pub.getEncoded();

        // attributes [0] IMPLICIT SET {} — empty
        byte[] attrsDer = new byte[]{(byte) 0xA0, 0x00};

        // CertificationRequestInfo SEQUENCE
        byte[] certReqInfoContent = concat(version, subjectDer, spkiDer, attrsDer);
        byte[] certReqInfoDer = wrapSequence(certReqInfoContent);

        // Sign CertificationRequestInfo
        Signature signer = Signature.getInstance("SHA256withRSA");
        signer.initSign(priv);
        signer.update(certReqInfoDer);
        byte[] signature = signer.sign();

        // AlgorithmIdentifier for SHA256withRSA (OID 1.2.840.113549.1.1.11)
        byte[] algIdDer = new byte[]{
            0x30, 0x0D,
            0x06, 0x09,
            0x2A, (byte)0x86, 0x48, (byte)0x86, (byte)0xF7, 0x0D, 0x01, 0x01, 0x0B,
            0x05, 0x00
        };

        // BIT STRING wrapping signature
        byte[] sigBitString = wrapBitString(signature);

        // Final CertificationRequest SEQUENCE
        return wrapSequence(concat(certReqInfoDer, algIdDer, sigBitString));
    }

    // --- DER helpers ---

    private static byte[] derLength(int len) {
        if (len < 128)  return new byte[]{(byte) len};
        if (len < 256)  return new byte[]{(byte) 0x81, (byte) len};
        return new byte[]{(byte) 0x82, (byte)(len >> 8), (byte) len};
    }

    private static byte[] wrapTag(int tag, byte[] content) {
        byte[] lenBytes = derLength(content.length);
        byte[] out = new byte[1 + lenBytes.length + content.length];
        out[0] = (byte) tag;
        System.arraycopy(lenBytes, 0, out, 1, lenBytes.length);
        System.arraycopy(content, 0, out, 1 + lenBytes.length, content.length);
        return out;
    }

    private static byte[] wrapSequence(byte[] content)  { return wrapTag(0x30, content); }

    private static byte[] wrapBitString(byte[] data) {
        // Prepend 0x00 (no unused bits)
        byte[] content = new byte[data.length + 1];
        content[0] = 0x00;
        System.arraycopy(data, 0, content, 1, data.length);
        return wrapTag(0x03, content);
    }

    private static byte[] concat(byte[]... arrays) {
        int total = 0;
        for (byte[] a : arrays) total += a.length;
        byte[] result = new byte[total];
        int off = 0;
        for (byte[] a : arrays) {
            System.arraycopy(a, 0, result, off, a.length);
            off += a.length;
        }
        return result;
    }

    // -------------------------------------------------------------------------
    // PEM / DER utilities
    // -------------------------------------------------------------------------

    private static String derToPem(byte[] der, String label) {
        String encoded = Base64.encodeToString(der, Base64.DEFAULT);
        return "-----BEGIN " + label + "-----\n" + encoded + "-----END " + label + "-----\n";
    }

    private static byte[] pemToDer(String pem, String label) {
        String stripped = pem
                .replace("-----BEGIN " + label + "-----", "")
                .replace("-----END "   + label + "-----", "")
                .replaceAll("\\s", "");
        return Base64.decode(stripped, Base64.DEFAULT);
    }

    private X509Certificate parseCertPem(byte[] pem) throws Exception {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        return (X509Certificate) cf.generateCertificate(
                new java.io.ByteArrayInputStream(pem));
    }

    /**
     * Parses an X.509 certificate from DER bytes.
     */
    public X509Certificate parseCertDer(byte[] der) throws Exception {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        return (X509Certificate) cf.generateCertificate(
                new java.io.ByteArrayInputStream(der));
    }

    // -------------------------------------------------------------------------
    // File I/O
    // -------------------------------------------------------------------------

    private void writeFile(String name, byte[] data) throws Exception {
        File f = new File(context.getFilesDir(), name);
        try (FileOutputStream fos = new FileOutputStream(f)) {
            fos.write(data);
        }
    }

    private byte[] readFile(String name) throws Exception {
        File f = new File(context.getFilesDir(), name);
        try (FileInputStream fis = new FileInputStream(f);
             ByteArrayOutputStream bos = new ByteArrayOutputStream()) {
            byte[] buf = new byte[4096];
            int n;
            while ((n = fis.read(buf)) != -1) bos.write(buf, 0, n);
            return bos.toByteArray();
        }
    }

    // -------------------------------------------------------------------------
    // HTTPS helpers (trust-all for CA server registration)
    // -------------------------------------------------------------------------

    /** Custom trust-manager that accepts the CA server's self-signed TLS cert. */
    private static final TrustManager[] TRUST_ALL = new TrustManager[]{
        new X509TrustManager() {
            @Override public void checkClientTrusted(java.security.cert.X509Certificate[] c, String a) {}
            @Override public void checkServerTrusted(java.security.cert.X509Certificate[] c, String a) {}
            @Override public java.security.cert.X509Certificate[] getAcceptedIssuers() { return new java.security.cert.X509Certificate[0]; }
        }
    };

    private static final HostnameVerifier ALL_HOSTS = (hostname, session) -> true;

    private SSLContext getTrustAllSslContext() throws Exception {
        SSLContext sc = SSLContext.getInstance("TLS");
        sc.init(null, TRUST_ALL, new SecureRandom());
        return sc;
    }

    private String httpsGet(String urlStr) {
        try {
            URL url = new URL(urlStr);
            HttpsURLConnection conn = (HttpsURLConnection) url.openConnection();
            conn.setSSLSocketFactory(getTrustAllSslContext().getSocketFactory());
            conn.setHostnameVerifier(ALL_HOSTS);
            conn.setRequestMethod("GET");
            conn.setConnectTimeout(10_000);
            conn.setReadTimeout(10_000);

            int code = conn.getResponseCode();
            InputStream is = (code >= 200 && code < 300) ? conn.getInputStream()
                                                          : conn.getErrorStream();
            return readStream(is);
        } catch (Exception e) {
            Log.e(TAG, "HTTPS GET failed: " + urlStr, e);
            return null;
        }
    }

    private String httpsPost(String urlStr, String body, String contentType) {
        try {
            URL url = new URL(urlStr);
            HttpsURLConnection conn = (HttpsURLConnection) url.openConnection();
            conn.setSSLSocketFactory(getTrustAllSslContext().getSocketFactory());
            conn.setHostnameVerifier(ALL_HOSTS);
            conn.setRequestMethod("POST");
            conn.setRequestProperty("Content-Type", contentType);
            conn.setDoOutput(true);
            conn.setConnectTimeout(15_000);
            conn.setReadTimeout(15_000);

            try (OutputStream os = conn.getOutputStream()) {
                os.write(body.getBytes("UTF-8"));
            }

            int code = conn.getResponseCode();
            InputStream is = (code >= 200 && code < 300) ? conn.getInputStream()
                                                          : conn.getErrorStream();
            return readStream(is);
        } catch (Exception e) {
            Log.e(TAG, "HTTPS POST failed: " + urlStr, e);
            return null;
        }
    }

    private String readStream(InputStream is) throws Exception {
        if (is == null) return null;
        try (BufferedReader br = new BufferedReader(new InputStreamReader(is, "UTF-8"))) {
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = br.readLine()) != null) {
                sb.append(line).append("\n");
            }
            return sb.toString();
        }
    }
}
