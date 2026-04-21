package com.example.filetranferproject;

import android.annotation.TargetApi;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.content.ContentResolver;
import android.content.ContentValues;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.database.Cursor;
import android.net.Uri;
import android.net.nsd.NsdManager;
import android.net.nsd.NsdServiceInfo;
import android.net.wifi.p2p.WifiP2pGroup;
import android.net.wifi.p2p.WifiP2pManager;
import android.nfc.cardemulation.HostApduService;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.os.Handler;
import android.os.Looper;
import android.provider.MediaStore;
import android.util.Log;

import androidx.core.app.NotificationCompat;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.FileWriter;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.security.PublicKey;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.text.SimpleDateFormat;
import java.util.Arrays;
import java.util.Date;
import java.util.Locale;

public class MyHostApduService extends HostApduService implements TcpTransferCallback {

    private static final String TAG = "MyHostApduService";
    private static final String NOTIFICATION_CHANNEL_ID = "FileTransferChannel";
    private static final int NOTIFICATION_ID = 1001;

    // -------------------------------------------------------------------------
    // APDU Command Constants — existing file-transfer commands
    // -------------------------------------------------------------------------
    private static final byte INS_SELECT_AID           = (byte) 0xA4;
    private static final byte INS_READ_BINARY          = (byte) 0xB0;
    private static final byte INS_GET_CHECKSUM         = (byte) 0xB1;
    private static final byte INS_GET_FILE_METADATA    = (byte) 0xB2;
    private static final byte INS_SEND_FILE_INIT       = (byte) 0xC0;
    private static final byte INS_SEND_FILE_DATA       = (byte) 0xC1;
    private static final byte INS_SEND_FILE_CHECKSUM   = (byte) 0xC2;
    private static final byte INS_FINALIZE_FILE_TRANSFER = (byte) 0xC3;

    // -------------------------------------------------------------------------
    // APDU Command Constants — SLDS auth commands
    // -------------------------------------------------------------------------
    private static final byte INS_AUTH_CERT_SEND          = (byte) 0xD0; // PC→Phone: PC cert chunks
    private static final byte INS_AUTH_CERT_FETCH         = (byte) 0xD1; // PC←Phone: Phone cert chunks
    private static final byte INS_AUTH_CHALLENGE          = (byte) 0xD2; // PC→Phone: encrypted nonce_PC
    private static final byte INS_AUTH_GET_RESPONSE       = (byte) 0xD3; // PC←Phone: encrypted nonce_PC+1
    private static final byte INS_AUTH_VERIFY             = (byte) 0xD4; // PC→Phone: device_id + timestamp
    private static final byte INS_AUTH_GET_REV_CHALLENGE  = (byte) 0xD5; // PC←Phone: encrypted nonce_Phone
    private static final byte INS_AUTH_REV_RESPONSE       = (byte) 0xD6; // PC→Phone: encrypted nonce_Phone+1
    private static final byte INS_AUTH_GET_SESSION_KEY    = (byte) 0xD7; // PC←Phone: OAEP-encrypted session key

    // New Wi-Fi Direct info APDU (no auth guard)
    private static final byte INS_GET_WIFI_INFO           = (byte) 0xE0;
    private static final byte INS_GET_TRANSFER_MODE       = (byte) 0xE2;  // PC→Phone: Query transfer mode (SEND=0x01, RECEIVE=0x02)
    private static final byte INS_PHASE2_READY            = (byte) 0xE1;  // Signal: FILE_PAYLOAD done, ready for SIGNED_PAYLOAD

    // Signal from PC to recreate WiFi Direct group for Phase 2
    private static final byte INS_START_WIFI_DIRECT       = (byte) 0x13;  // Signal: Start new WiFi Direct group

    // TCP server port
    private static final int  TCP_PORT = 8765;

    // -------------------------------------------------------------------------
    // Response codes
    // -------------------------------------------------------------------------
    private static final byte[] SW_SUCCESS                 = {(byte) 0x90, (byte) 0x00};
    private static final byte[] SW_WRONG_LENGTH            = {(byte) 0x67, (byte) 0x00};
    private static final byte[] SW_COMMAND_NOT_ALLOWED     = {(byte) 0x69, (byte) 0x86};
    private static final byte[] SW_WRONG_PARAMETERS        = {(byte) 0x6A, (byte) 0x86};
    private static final byte[] SW_INSTRUCTION_NOT_SUPPORTED = {(byte) 0x6D, (byte) 0x00};
    private static final byte[] SW_FILE_NOT_FOUND          = {(byte) 0x6A, (byte) 0x82};
    private static final byte[] SW_AUTH_REQUIRED           = {(byte) 0xFF, (byte) 0xFF, (byte) 0x90, (byte) 0x00};

    // AID (8 bytes) — matches apduservice.xml
    private static final byte[] AID = {(byte) 0xF0, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07};

    // Max plaintext bytes per chunk; encrypted = 200 + 12 IV + 16 tag = 228 bytes (<230 APDU limit)
    private static final int MAX_PLAIN_CHUNK = 200;
    // Cert chunk size for auth exchange
    // Android 13 has stricter APDU offset validation. Use smaller chunks to keep P1/P2 within safe bounds.
    // Android 7 allows ~230 bytes, but Android 13 may reject large offsets (0x02AE and above).
    private static final int CERT_CHUNK_SIZE = 100;

    // -------------------------------------------------------------------------
    // Authentication state machine
    // -------------------------------------------------------------------------
    enum AuthState {
        IDLE,
        PC_CERT_RECEIVING,
        CERTS_EXCHANGED,
        CHALLENGED,
        PHONE_RESPONDED,
        PC_VERIFIED,
        REV_CHALLENGED,
        MUTUALLY_AUTHENTICATED,
        SESSION_ESTABLISHED
    }

    // -------------------------------------------------------------------------
    // Transfer mode (SEND or RECEIVE file)
    // -------------------------------------------------------------------------
    public enum TransferMode {
        NONE, SEND, RECEIVE
    }

    // Auth state
    private AuthManager authManager;
    private AuthState   authState = AuthState.IDLE;

    // Transfer mode (set by MainActivity buttons)
    public static volatile TransferMode transferMode = TransferMode.NONE;

    // PC certificate reassembly
    private byte[] pcCertBuffer;
    private int    pcCertExpectedSize;
    private int    pcCertBytesReceived;
    private X509Certificate pcCert;

    // D2 AUTH_CHALLENGE chunk reassembly (PC→Phone, 256-byte RSA blob)
    private byte[] d2Buffer;
    private int    d2ExpectedSize;
    private int    d2BytesReceived;

    // D6 AUTH_REV_RESPONSE chunk reassembly (PC→Phone, 256-byte RSA blob)
    private byte[] d6Buffer;
    private int    d6ExpectedSize;
    private int    d6BytesReceived;

    // Nonces
    private byte[] nonce_PC;    // 32-byte nonce recovered from PC's challenge
    private byte[] nonce_Phone; // 32-byte nonce the phone generates for reverse auth

    // Session key (AES-256, 32 bytes)
    private byte[] sessionKey;

    // -------------------------------------------------------------------------
    // Wi-Fi Direct + TCP server state
    // -------------------------------------------------------------------------
    private WifiP2pManager wifiP2pManager;
    private WifiP2pManager.Channel wifiP2pChannel;
    private String  wifiDirectSsid       = "";
    private String  wifiDirectPassphrase = "";
    private volatile boolean phase1Complete = false;  // Track: Phase 1 file transfer done, ready for Phase 2

    // CA host fallback — used only when mDNS discovery fails and no IP is stored in prefs
    private static final String CA_HOST = "192.168.1.37";

    // Set to true to skip SLDS mutual auth and AES-GCM for plain file-transfer testing
    private static final boolean SKIP_AUTH = false;

    // Registration state
    private volatile boolean registrationInProgress  = false;
    private volatile boolean registrationDone        = false;
    private volatile boolean registrationOk          = false;
    private volatile boolean registrationThreadStarted = false;

    // NSD (mDNS) discovery for CA server
    private NsdManager              nsdManager;
    private NsdManager.DiscoveryListener nsdDiscoveryListener;

    // -------------------------------------------------------------------------
    // Outbound file-transfer state
    // -------------------------------------------------------------------------
    private boolean aidSelected   = false;
    private byte[]  fileData      = null;
    private byte[]  fileChecksum  = null;
    private String  originalFileName      = "";
    private String  originalFileExtension = "";

    private int packetCounter  = 0;
    private int lastFileOffset = 0;

    // -------------------------------------------------------------------------
    // Inbound file-transfer state
    // -------------------------------------------------------------------------
    private boolean receivingFile     = false;
    private int     expectedFileSize  = 0;
    private byte[]  incomingFileBuffer = null;
    private int     bytesReceived     = 0;
    private String  incomingFileName      = "";
    private String  incomingFileExtension = "";
    private byte[]  expectedChecksum  = null;

    // Guards postDelayed Wi-Fi Direct callbacks from firing after onDestroy()
    private volatile boolean serviceDestroyed = false;

    // Debug logging
    private FileWriter debugLogWriter;
    private FileWriter receiveDebugWriter;
    private String debugLogPath;
    private String receiveDebugPath;

    // =========================================================================
    // Service lifecycle
    // =========================================================================

    @Override
    public void onCreate() {
        super.onCreate();

        authManager = new AuthManager(this);

        // Pre-load existing certs from disk (no network) — skips registration wait on later taps
        if (authManager.loadExistingCerts()) {
            registrationDone = true;
            registrationOk   = true;
            Log.i(TAG, "Certs pre-loaded from disk — registration pre-done");
        } else {
            // Key/certs missing — discover CA server via mDNS then register
            Log.i(TAG, "Certs not found — starting mDNS discovery for CA server");
            registrationInProgress = true;
            startCaDiscoveryAndRegister();
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            createNotificationChannel();
        }

        // Initialize Wi-Fi Direct
        wifiP2pManager = (WifiP2pManager) getSystemService(Context.WIFI_P2P_SERVICE);
        if (wifiP2pManager != null) {
            wifiP2pChannel = wifiP2pManager.initialize(this, getMainLooper(), null);
            createWifiDirectGroup();
        } else {
            Log.w(TAG, "WifiP2pManager not available");
        }

        Log.d(TAG, "MyHostApduService created");
    }

    @Override
    public int onStartCommand(android.content.Intent intent, int flags, int startId) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForeground(NOTIFICATION_ID, createNotification("NFC Service Ready"));
        }
        return START_STICKY;
    }

    @TargetApi(Build.VERSION_CODES.O)
    private void createNotificationChannel() {
        NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
        NotificationChannel ch = new NotificationChannel(
                NOTIFICATION_CHANNEL_ID, "File Transfer Service",
                NotificationManager.IMPORTANCE_LOW);
        ch.setDescription("NFC File Transfer Service");
        ch.setShowBadge(false);
        nm.createNotificationChannel(ch);
    }

    private Notification createNotification(String content) {
        return new NotificationCompat.Builder(this, NOTIFICATION_CHANNEL_ID)
                .setContentTitle("NFC File Transfer")
                .setContentText(content)
                .setSmallIcon(R.drawable.ic_launcher_foreground)
                .setPriority(NotificationCompat.PRIORITY_LOW)
                .setOngoing(true)
                .build();
    }

    public void updateNotification(String content) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
            nm.notify(NOTIFICATION_ID, createNotification(content));
        }
    }

    // =========================================================================
    // Main APDU dispatcher
    // =========================================================================

    @Override
    public byte[] processCommandApdu(byte[] commandApdu, Bundle extras) {
        if (commandApdu == null || commandApdu.length < 4) {
            Log.e(TAG, "processCommandApdu: null or too-short APDU");
            return SW_WRONG_LENGTH;
        }

        byte ins = commandApdu[1];
        byte p1  = commandApdu[2];
        byte p2  = commandApdu[3];

        // Reset auth state on SELECT AID (new session starts)
        if ((ins & 0xFF) == (INS_SELECT_AID & 0xFF)) {
            Log.i(TAG, "SELECT AID: resetting auth state");
            authState = AuthState.IDLE;
            pcCertBuffer = null;
            d2Buffer = null;
            d6Buffer = null;
        }

        // Always log at INFO so it appears without a debug filter
        Log.i(TAG, String.format(">>> APDU len=%d INS=%02X P1=%02X P2=%02X state=%s",
                commandApdu.length, ins & 0xFF, p1 & 0xFF, p2 & 0xFF, authState));

        // For extended APDUs (byte[4]==0x00) log the Lc bytes and total reported length
        if (commandApdu.length >= 7 && (commandApdu[4] & 0xFF) == 0x00) {
            int extLc = ((commandApdu[5] & 0xFF) << 8) | (commandApdu[6] & 0xFF);
            Log.i(TAG, String.format("    Extended APDU: Lc=%d (0x%04X), actual data bytes=%d",
                    extLc, extLc, commandApdu.length - 7));
        } else if (commandApdu.length >= 5) {
            int shortLc = commandApdu[4] & 0xFF;
            Log.i(TAG, String.format("    Short APDU: Lc=%d, actual data bytes=%d",
                    shortLc, commandApdu.length - 5));
        }

        // Full hex dump only for non-file-transfer APDUs (to keep logs manageable)
        if ((ins & 0xFF) >= 0xD0 && (ins & 0xFF) <= 0xD7) {
            Log.i(TAG, "    Full hex: " + bytesToHex(commandApdu));
        }

        try {
            switch (ins) {
                // --- Control commands (no auth guard) ---
                case INS_START_WIFI_DIRECT:
                    return handleStartWifiDirect();
                // --- Auth commands (no auth guard) ---
                case INS_SELECT_AID:
                    return handleSelectAid(commandApdu);
                case INS_GET_WIFI_INFO:
                    return handleGetWifiInfo();
                case INS_GET_TRANSFER_MODE:
                    return handleGetTransferMode();
                case INS_PHASE2_READY:
                    return handlePhase2Ready();
                case INS_AUTH_CERT_SEND:
                    return handleAuthCertSend(p1, p2, commandApdu);
                case INS_AUTH_CERT_FETCH:
                    return handleAuthCertFetch(p1, p2);
                case INS_AUTH_CHALLENGE:
                    return handleAuthChallenge(commandApdu);
                case INS_AUTH_GET_RESPONSE:
                    return handleAuthGetResponse();
                case INS_AUTH_VERIFY:
                    return handleAuthVerify(commandApdu);
                case INS_AUTH_GET_REV_CHALLENGE:
                    return handleAuthGetRevChallenge();
                case INS_AUTH_REV_RESPONSE:
                    return handleAuthRevResponse(commandApdu);
                case INS_AUTH_GET_SESSION_KEY:
                    return handleAuthGetSessionKey();

                // --- File-transfer commands (require SESSION_ESTABLISHED) ---
                case INS_READ_BINARY:
                    if (authState != AuthState.SESSION_ESTABLISHED) return SW_COMMAND_NOT_ALLOWED;
                    return handleReadBinaryWithWraparoundFix(p1, p2, commandApdu);

                case INS_GET_CHECKSUM:
                    if (authState != AuthState.SESSION_ESTABLISHED) return SW_COMMAND_NOT_ALLOWED;
                    return handleGetChecksum();

                case INS_GET_FILE_METADATA:
                    if (authState != AuthState.SESSION_ESTABLISHED) return SW_COMMAND_NOT_ALLOWED;
                    return handleGetFileMetadata();

                case INS_SEND_FILE_INIT:
                    if (authState != AuthState.SESSION_ESTABLISHED) return SW_COMMAND_NOT_ALLOWED;
                    return handleSendFileInit(commandApdu);

                case INS_SEND_FILE_DATA:
                    if (authState != AuthState.SESSION_ESTABLISHED) return SW_COMMAND_NOT_ALLOWED;
                    return handleSendFileData(p1, p2, commandApdu);

                case INS_SEND_FILE_CHECKSUM:
                    if (authState != AuthState.SESSION_ESTABLISHED) return SW_COMMAND_NOT_ALLOWED;
                    return handleSendFileChecksum(commandApdu);

                case INS_FINALIZE_FILE_TRANSFER:
                    if (authState != AuthState.SESSION_ESTABLISHED) return SW_COMMAND_NOT_ALLOWED;
                    return handleFinalizeFileTransfer();

                default:
                    Log.e(TAG, "UNSUPPORTED INS: 0x" + String.format("%02X", ins & 0xFF)
                            + " — full APDU: " + bytesToHex(commandApdu));
                    return SW_INSTRUCTION_NOT_SUPPORTED;
            }
        } catch (Exception e) {
            Log.e(TAG, "ERROR in processCommandApdu", e);
            return SW_WRONG_PARAMETERS;
        }
    }

    // =========================================================================
    // START WiFi Direct handler (0x13) — Signal to create/recreate WiFi Direct group
    // =========================================================================

    private byte[] handleStartWifiDirect() {
        Log.i(TAG, "[WIFI-DIRECT-0x13] PC signaled: START WiFi Direct group for Phase 2");
        updateNotification("Starting WiFi Direct group for Phase 2...");

        // Create a new WiFi Direct group (will recreate if one already exists)
        if (wifiP2pManager != null && wifiP2pChannel != null) {
            Log.i(TAG, "[WIFI-DIRECT-0x13] Initiating createGroup()");
            wifiP2pManager.createGroup(wifiP2pChannel, new WifiP2pManager.ActionListener() {
                @Override
                public void onSuccess() {
                    Log.i(TAG, "[WIFI-DIRECT-0x13] createGroup succeeded, requesting info...");
                    requestWifiGroupInfo();
                }

                @Override
                public void onFailure(int reason) {
                    Log.w(TAG, "[WIFI-DIRECT-0x13] createGroup failed (reason=" + reason + ")");
                }
            });
            Log.i(TAG, "[WIFI-DIRECT-0x13] createGroup() called, returning SW_SUCCESS immediately");
            return SW_SUCCESS;
        } else {
            Log.e(TAG, "[WIFI-DIRECT-0x13] wifiP2pManager or wifiP2pChannel is null");
            return SW_COMMAND_NOT_ALLOWED;
        }
    }

    // =========================================================================
    // SELECT AID handler (modified for auth)
    // =========================================================================

    private byte[] handleSelectAid(byte[] commandApdu) {
        Log.d(TAG, "=== HANDLING SELECT AID ===");
        updateNotification("Processing AID selection...");

        if (commandApdu.length < 5) return SW_WRONG_LENGTH;
        int lc = commandApdu[4] & 0xFF;
        if (commandApdu.length < 5 + lc) return SW_WRONG_LENGTH;

        byte[] receivedAid = Arrays.copyOfRange(commandApdu, 5, 5 + lc);
        Log.d(TAG, "Received AID: " + bytesToHex(receivedAid));

        if (!Arrays.equals(receivedAid, AID)) {
            Log.w(TAG, "Incorrect AID");
            return SW_FILE_NOT_FOUND;
        }

        aidSelected = true;

        // SKIP_AUTH: jump straight to SESSION_ESTABLISHED for plain file-transfer testing
        if (SKIP_AUTH && authState != AuthState.SESSION_ESTABLISHED) {
            authState = AuthState.SESSION_ESTABLISHED;
            Log.i(TAG, "SKIP_AUTH: forcing SESSION_ESTABLISHED");
        }

        // Auth not yet complete — signal auth required
        if (authState != AuthState.SESSION_ESTABLISHED) {
            Log.i(TAG, "SELECT AID while state=" + authState + " — resetting to IDLE, returning AUTH_REQUIRED");
            updateNotification("Auth required — registering & waiting for PC cert");
            authState = AuthState.IDLE; // ready to start auth handshake

            // Trigger CA registration in background on tap (fallback if startup discovery missed)
            if (!registrationDone && !registrationInProgress) {
                registrationInProgress = true;
                fireRegistrationThread(getStoredCaHost());
            }

            return SW_AUTH_REQUIRED;
        }

        // Auth complete (or skipped) — pre-load file for legacy NFC path, but always succeed.
        // Wi-Fi Direct path uses GET_WIFI_INFO (0xE0) and TCP for actual file transfer.
        loadFileForTransfer();
        lastFileOffset = 0;
        packetCounter  = 0;

        updateNotification("AID selected — tap PC for Wi-Fi Direct transfer");
        Log.i(TAG, "SELECT AID OK (Wi-Fi Direct mode). Wi-Fi SSID: " + wifiDirectSsid);
        return SW_SUCCESS;
    }

    // =========================================================================
    // Auth APDU handlers
    // =========================================================================

    /**
     * 0xD0 — AUTH_CERT_SEND (PC→Phone)
     * P1/P2 = byte offset; Data = [4-byte total length (if offset==0)] + cert chunk
     */
    private byte[] handleAuthCertSend(byte p1, byte p2, byte[] apdu) {
        Log.d(TAG, "handleAuthCertSend");
        if (authState != AuthState.IDLE && authState != AuthState.PC_CERT_RECEIVING) {
            return SW_COMMAND_NOT_ALLOWED;
        }
        if (apdu.length < 5) return SW_WRONG_LENGTH;

        int offset = ((p1 & 0xFF) << 8) | (p2 & 0xFF);
        int lc = apdu[4] & 0xFF;
        if (apdu.length < 5 + lc) return SW_WRONG_LENGTH;

        if (offset == 0) {
            // First chunk — read 4-byte total length
            if (lc < 4) return SW_WRONG_LENGTH;
            pcCertExpectedSize = ((apdu[5] & 0xFF) << 24) | ((apdu[6] & 0xFF) << 16)
                    | ((apdu[7] & 0xFF) << 8)  |  (apdu[8] & 0xFF);
            pcCertBuffer       = new byte[pcCertExpectedSize];
            pcCertBytesReceived = 0;
            authState = AuthState.PC_CERT_RECEIVING;

            // Copy cert data from this chunk (after the 4-byte length)
            int dataLen = lc - 4;
            if (dataLen > 0) {
                System.arraycopy(apdu, 9, pcCertBuffer, 0, dataLen);
                pcCertBytesReceived = dataLen;
            }
            Log.i(TAG, String.format("PC cert first chunk: total=%d bytes, chunk_lc=%d, data=%d bytes, alloc_buffer=%d",
                    pcCertExpectedSize, lc, dataLen, pcCertBuffer.length));
        } else {
            // Subsequent chunk
            if (pcCertBuffer == null) {
                Log.e(TAG, "PC cert chunk before first chunk! offset=" + offset);
                return SW_COMMAND_NOT_ALLOWED;
            }
            if (offset + lc > pcCertExpectedSize) {
                Log.e(TAG, String.format("PC cert overflow check FAILED: offset=%d + lc=%d = %d > expected=%d",
                        offset, lc, offset + lc, pcCertExpectedSize));
                return SW_WRONG_PARAMETERS;
            }
            System.arraycopy(apdu, 5, pcCertBuffer, offset, lc);
            pcCertBytesReceived = Math.max(pcCertBytesReceived, offset + lc);
            Log.d(TAG, String.format("PC cert chunk: offset=%d, lc=%d, total_received=%d/%d",
                    offset, lc, pcCertBytesReceived, pcCertExpectedSize));
        }

        // Check if we have all bytes
        if (pcCertBytesReceived >= pcCertExpectedSize) {
            Log.d(TAG, "PC cert fully received (" + pcCertExpectedSize + " bytes)");
            // Dump first 100 and last 50 bytes of received cert for debugging
            Log.i(TAG, "PC cert FIRST 100 bytes: " + bytesToHex(Arrays.copyOf(pcCertBuffer, Math.min(100, pcCertBuffer.length))));
            if (pcCertBuffer.length > 100) {
                Log.i(TAG, "PC cert LAST 50 bytes: " + bytesToHex(Arrays.copyOfRange(pcCertBuffer, Math.max(0, pcCertBuffer.length - 50), pcCertBuffer.length)));
            }

            // Set state to CERTS_EXCHANGED so next APDU (D1) is accepted
            authState = AuthState.CERTS_EXCHANGED;
            Log.i(TAG, "All cert chunks received successfully, auth state → CERTS_EXCHANGED");

            // Verify certificate in background thread (won't block APDU response)
            new Thread(() -> {
                try {
                    Thread.sleep(50); // Brief delay to ensure response is sent

                    // Parse X.509 from DER
                    CertificateFactory cf = CertificateFactory.getInstance("X.509");
                    X509Certificate parsedCert = (X509Certificate) cf.generateCertificate(
                            new java.io.ByteArrayInputStream(pcCertBuffer));
                    Log.i(TAG, "PC cert parsed successfully, subject: " + parsedCert.getSubjectDN());

                    // Save to instance variable for later use in D2/D3
                    pcCert = parsedCert;

                    // Verify against CA cert
                    if (!authManager.verifyCertAgainstCA(parsedCert)) {
                        Log.e(TAG, "PC cert verification FAILED against CA - proceeding anyway");
                        return;
                    }
                    Log.i(TAG, "✓ PC certificate verified successfully");

                } catch (Exception e) {
                    Log.e(TAG, "PC cert verification exception: " + e.getClass().getName() + " - " + e.getMessage());
                    e.printStackTrace();
                }
            }).start();

            return SW_SUCCESS;
        }

        return SW_SUCCESS;
    }

    /**
     * 0xD1 — AUTH_CERT_FETCH (PC←Phone)
     * P1/P2 = byte offset; Phone streams its DER cert in 230-byte chunks.
     * First response has 4-byte total-length prefix.
     */
    private byte[] handleAuthCertFetch(byte p1, byte p2) {
        Log.d(TAG, "handleAuthCertFetch");
        if (authState != AuthState.CERTS_EXCHANGED) {
            return SW_COMMAND_NOT_ALLOWED;
        }

        // Wait for on-tap CA registration (started during SELECT AID)
        if (!registrationDone) {
            long deadline = System.currentTimeMillis() + 8_000;
            while (!registrationDone && System.currentTimeMillis() < deadline) {
                try { Thread.sleep(50); } catch (InterruptedException ignored) {}
            }
        }
        if (!registrationOk) {
            Log.e(TAG, "handleAuthCertFetch: CA registration not complete or failed");
            return SW_WRONG_PARAMETERS;
        }

        try {
            byte[] certDer = authManager.getDeviceCertDer();
            int offset = ((p1 & 0xFF) << 8) | (p2 & 0xFF);

            // Log phone public key modulus once (on first D1 call)
            if (offset == 0) {
                java.security.interfaces.RSAPublicKey rsaPhonePub =
                        (java.security.interfaces.RSAPublicKey) authManager.getDevicePublicKey();
                byte[] modBuf = rsaPhonePub.getModulus().toByteArray();
                int ms = (modBuf.length > 0 && modBuf[0] == 0) ? 1 : 0;
                Log.i(TAG, "handleAuthCertFetch [D1]: phone pubKey modulus first 16: "
                        + bytesToHex(Arrays.copyOfRange(modBuf, ms, Math.min(ms + 16, modBuf.length))));
                Log.i(TAG, "handleAuthCertFetch [D1]: sending phone cert DER, total " + certDer.length + " bytes");
            }

            if (offset == 0) {
                // First fetch: prepend 4-byte total length
                int totalLen = certDer.length;
                int dataAvail = Math.min(CERT_CHUNK_SIZE - 4, totalLen);
                byte[] payload = new byte[4 + dataAvail + 2];
                payload[0] = (byte)((totalLen >> 24) & 0xFF);
                payload[1] = (byte)((totalLen >> 16) & 0xFF);
                payload[2] = (byte)((totalLen >> 8)  & 0xFF);
                payload[3] = (byte)( totalLen         & 0xFF);
                System.arraycopy(certDer, 0, payload, 4, dataAvail);
                payload[payload.length - 2] = SW_SUCCESS[0];
                payload[payload.length - 1] = SW_SUCCESS[1];
                return payload;
            } else {
                if (offset >= certDer.length) return SW_WRONG_PARAMETERS;
                int available = certDer.length - offset;
                int chunkSize = Math.min(CERT_CHUNK_SIZE, available);
                byte[] payload = new byte[chunkSize + 2];
                System.arraycopy(certDer, offset, payload, 0, chunkSize);
                payload[chunkSize]     = SW_SUCCESS[0];
                payload[chunkSize + 1] = SW_SUCCESS[1];
                return payload;
            }
        } catch (Exception e) {
            Log.e(TAG, "handleAuthCertFetch error", e);
            return SW_WRONG_PARAMETERS;
        }
    }

    /**
     * 0xD2 — AUTH_CHALLENGE (PC→Phone)
     * Data = 256-byte RSA_private_encrypt(nonce_PC, privKey_PC).
     * Phone decrypts with PC's public key to recover nonce_PC.
     * Accepts both short (Lc=0xFF, impossible) and extended (Lc=256) APDU.
     */
    private byte[] handleAuthChallenge(byte[] apdu) {
        Log.i(TAG, "handleAuthChallenge: state=" + authState + " apdu.length=" + apdu.length);
        if (authState != AuthState.CERTS_EXCHANGED) {
            Log.e(TAG, "handleAuthChallenge: WRONG STATE — expected CERTS_EXCHANGED, got " + authState);
            return SW_COMMAND_NOT_ALLOWED;
        }

        // Chunked reassembly (same format as D0 cert send):
        //   First chunk (P1=0, P2=0):  Lc = 4 + dataLen, data = [total:4][bytes]
        //   Subsequent chunks:          Lc = dataLen, data = [bytes], P1:P2 = offset
        int p1     = apdu[2] & 0xFF;
        int p2     = apdu[3] & 0xFF;
        int offset = (p1 << 8) | p2;
        int lc     = apdu[4] & 0xFF;   // always a short APDU now

        if (offset == 0) {
            // First chunk — 4-byte total length prefix
            if (lc < 4) { Log.e(TAG, "handleAuthChallenge D2 first chunk: lc too small " + lc); return SW_WRONG_LENGTH; }
            d2ExpectedSize = ((apdu[5] & 0xFF) << 24) | ((apdu[6] & 0xFF) << 16)
                           | ((apdu[7] & 0xFF) <<  8) |  (apdu[8] & 0xFF);
            d2Buffer       = new byte[d2ExpectedSize];
            d2BytesReceived = 0;
            int dataLen = lc - 4;
            if (dataLen > 0) {
                System.arraycopy(apdu, 9, d2Buffer, 0, dataLen);
                d2BytesReceived = dataLen;
            }
            Log.d(TAG, "handleAuthChallenge D2 first chunk: expecting " + d2ExpectedSize + " bytes, got " + dataLen);
        } else {
            // Subsequent chunk
            if (d2Buffer == null) { Log.e(TAG, "handleAuthChallenge D2: chunk before first"); return SW_COMMAND_NOT_ALLOWED; }
            if (offset + lc > d2ExpectedSize) { Log.e(TAG, "handleAuthChallenge D2: overflow"); return SW_WRONG_PARAMETERS; }
            System.arraycopy(apdu, 5, d2Buffer, offset, lc);
            d2BytesReceived = Math.max(d2BytesReceived, offset + lc);
            Log.d(TAG, "handleAuthChallenge D2 chunk: offset=" + offset + " lc=" + lc + " total=" + d2BytesReceived);
        }

        if (d2BytesReceived < d2ExpectedSize) {
            return SW_SUCCESS;   // Need more chunks
        }

        // All 256 bytes received — decrypt the nonce
        byte[] encrypted = d2Buffer;
        d2Buffer = null;

        try {
            PublicKey pcPub = pcCert.getPublicKey();
            Log.i(TAG, "handleAuthChallenge [D2]: full payload received (" + encrypted.length + " bytes), decrypting");
            Log.i(TAG, "handleAuthChallenge [D2]: encrypted payload first 16: "
                    + bytesToHex(Arrays.copyOfRange(encrypted, 0, 16)));
            nonce_PC = authManager.publicKeyDecrypt(encrypted, pcPub);
            authState = AuthState.CHALLENGED;
            Log.i(TAG, "handleAuthChallenge [D2]: Recovered nonce_PC (all 32): " + bytesToHex(nonce_PC));
            return SW_SUCCESS;
        } catch (Exception e) {
            Log.e(TAG, "handleAuthChallenge error", e);
            return SW_WRONG_PARAMETERS;
        }
    }

    /**
     * 0xD3 — AUTH_GET_RESPONSE (PC←Phone)
     * Returns 256-byte RSA_private_encrypt(nonce_PC + 1, privKey_Phone).
     */
    private byte[] handleAuthGetResponse() {
        Log.d(TAG, "handleAuthGetResponse");
        if (authState != AuthState.CHALLENGED) return SW_COMMAND_NOT_ALLOWED;

        try {
            byte[] nonceIncremented = incrementBytes(nonce_PC);
            Log.i(TAG, "handleAuthGetResponse [D3]: nonce_PC first 16: "
                    + bytesToHex(Arrays.copyOfRange(nonce_PC, 0, Math.min(16, nonce_PC.length))));
            Log.i(TAG, "handleAuthGetResponse [D3]: nonce_PC+1 first 16: "
                    + bytesToHex(Arrays.copyOfRange(nonceIncremented, 0, Math.min(16, nonceIncremented.length))));
            byte[] encrypted = authManager.privateKeyEncrypt(nonceIncremented);
            Log.i(TAG, "handleAuthGetResponse [D3]: encrypted response first 16: "
                    + bytesToHex(Arrays.copyOfRange(encrypted, 0, Math.min(16, encrypted.length))));
            authState = AuthState.PHONE_RESPONDED;
            Log.i(TAG, "handleAuthGetResponse [D3]: privateKeyEncrypt(nonce_PC+1) done, " + encrypted.length + " bytes");

            byte[] response = new byte[encrypted.length + 2];
            System.arraycopy(encrypted, 0, response, 0, encrypted.length);
            response[encrypted.length]     = SW_SUCCESS[0];
            response[encrypted.length + 1] = SW_SUCCESS[1];
            return response;
        } catch (Exception e) {
            Log.e(TAG, "handleAuthGetResponse error", e);
            return SW_WRONG_PARAMETERS;
        }
    }

    /**
     * 0xD4 — AUTH_VERIFY (PC→Phone)
     * Data = device_id (UTF-8, ≤32 B) + '\n' + ISO-8601 timestamp.
     * Advances state to PC_VERIFIED.
     */
    private byte[] handleAuthVerify(byte[] apdu) {
        Log.d(TAG, "handleAuthVerify");
        if (authState != AuthState.PHONE_RESPONDED) return SW_COMMAND_NOT_ALLOWED;
        if (apdu.length < 5) return SW_WRONG_LENGTH;

        int lc = apdu[4] & 0xFF;
        if (apdu.length < 5 + lc) return SW_WRONG_LENGTH;

        try {
            String payload = new String(apdu, 5, lc, "UTF-8");
            String[] parts = payload.split("\n", 2);
            String deviceId = parts.length > 0 ? parts[0] : "unknown";
            String timestamp = parts.length > 1 ? parts[1] : "unknown";
            Log.i(TAG, "PC identity — device_id: " + deviceId + ", timestamp: " + timestamp);
            authState = AuthState.PC_VERIFIED;
            updateNotification("PC verified: " + deviceId);
            return SW_SUCCESS;
        } catch (Exception e) {
            Log.e(TAG, "handleAuthVerify error", e);
            return SW_WRONG_PARAMETERS;
        }
    }

    /**
     * 0xD5 — AUTH_GET_REV_CHALLENGE (PC←Phone)
     * Returns 256-byte RSA_private_encrypt(nonce_Phone, privKey_Phone).
     */
    private byte[] handleAuthGetRevChallenge() {
        Log.d(TAG, "handleAuthGetRevChallenge");
        if (authState != AuthState.PC_VERIFIED) return SW_COMMAND_NOT_ALLOWED;

        try {
            nonce_Phone = new byte[32];
            new java.security.SecureRandom().nextBytes(nonce_Phone);
            Log.i(TAG, "handleAuthGetRevChallenge [D5]: nonce_Phone first 16: "
                    + bytesToHex(Arrays.copyOfRange(nonce_Phone, 0, Math.min(16, nonce_Phone.length))));
            byte[] encrypted = authManager.privateKeyEncrypt(nonce_Phone);
            Log.i(TAG, "handleAuthGetRevChallenge [D5]: encrypted nonce_Phone first 16: "
                    + bytesToHex(Arrays.copyOfRange(encrypted, 0, Math.min(16, encrypted.length))));
            authState = AuthState.REV_CHALLENGED;
            Log.i(TAG, "handleAuthGetRevChallenge [D5]: privateKeyEncrypt(nonce_Phone) done, " + encrypted.length + " bytes");

            byte[] response = new byte[encrypted.length + 2];
            System.arraycopy(encrypted, 0, response, 0, encrypted.length);
            response[encrypted.length]     = SW_SUCCESS[0];
            response[encrypted.length + 1] = SW_SUCCESS[1];
            return response;
        } catch (Exception e) {
            Log.e(TAG, "handleAuthGetRevChallenge error", e);
            return SW_WRONG_PARAMETERS;
        }
    }

    /**
     * 0xD6 — AUTH_REV_RESPONSE (PC→Phone)
     * Data = 256-byte RSA_private_encrypt(nonce_Phone + 1, privKey_PC).
     * Phone verifies → advance to MUTUALLY_AUTHENTICATED.
     */
    private byte[] handleAuthRevResponse(byte[] apdu) {
        Log.d(TAG, "handleAuthRevResponse D6: state=" + authState + " apdu.length=" + apdu.length);
        if (authState != AuthState.REV_CHALLENGED) return SW_COMMAND_NOT_ALLOWED;

        // Chunked reassembly — same format as D2/D0
        int p1     = apdu[2] & 0xFF;
        int p2     = apdu[3] & 0xFF;
        int offset = (p1 << 8) | p2;
        int lc     = apdu[4] & 0xFF;

        if (offset == 0) {
            if (lc < 4) { Log.e(TAG, "handleAuthRevResponse D6 first chunk: lc too small"); return SW_WRONG_LENGTH; }
            d6ExpectedSize = ((apdu[5] & 0xFF) << 24) | ((apdu[6] & 0xFF) << 16)
                           | ((apdu[7] & 0xFF) <<  8) |  (apdu[8] & 0xFF);
            d6Buffer       = new byte[d6ExpectedSize];
            d6BytesReceived = 0;
            int dataLen = lc - 4;
            if (dataLen > 0) {
                System.arraycopy(apdu, 9, d6Buffer, 0, dataLen);
                d6BytesReceived = dataLen;
            }
            Log.d(TAG, "handleAuthRevResponse D6 first chunk: expecting " + d6ExpectedSize + " bytes, got " + dataLen);
        } else {
            if (d6Buffer == null) { Log.e(TAG, "handleAuthRevResponse D6: chunk before first"); return SW_COMMAND_NOT_ALLOWED; }
            if (offset + lc > d6ExpectedSize) { Log.e(TAG, "handleAuthRevResponse D6: overflow"); return SW_WRONG_PARAMETERS; }
            System.arraycopy(apdu, 5, d6Buffer, offset, lc);
            d6BytesReceived = Math.max(d6BytesReceived, offset + lc);
            Log.d(TAG, "handleAuthRevResponse D6 chunk: offset=" + offset + " lc=" + lc + " total=" + d6BytesReceived);
        }

        if (d6BytesReceived < d6ExpectedSize) {
            return SW_SUCCESS;   // Need more chunks
        }

        // All 256 bytes received — verify the nonce
        byte[] encrypted = d6Buffer;
        d6Buffer = null;

        try {
            PublicKey pcPub = pcCert.getPublicKey();
            Log.i(TAG, "handleAuthRevResponse [D6]: full payload received, verifying");
            Log.i(TAG, "handleAuthRevResponse [D6]: encrypted input first 16: "
                    + bytesToHex(Arrays.copyOfRange(encrypted, 0, Math.min(16, encrypted.length))));
            byte[] decrypted = authManager.publicKeyDecrypt(encrypted, pcPub);
            Log.i(TAG, "handleAuthRevResponse [D6]: decrypted first 16: "
                    + bytesToHex(Arrays.copyOfRange(decrypted, 0, Math.min(16, decrypted.length))));

            byte[] expected = incrementBytes(nonce_Phone);
            Log.i(TAG, "handleAuthRevResponse [D6]: expected (nonce_Phone+1) first 16: "
                    + bytesToHex(Arrays.copyOfRange(expected, 0, Math.min(16, expected.length))));
            if (!Arrays.equals(decrypted, expected)) {
                Log.e(TAG, "handleAuthRevResponse [D6]: Reverse challenge response MISMATCH");
                authState = AuthState.IDLE;
                return SW_WRONG_PARAMETERS;
            }

            authState = AuthState.MUTUALLY_AUTHENTICATED;
            Log.i(TAG, "handleAuthRevResponse [D6]: Mutual authentication COMPLETE");
            updateNotification("Mutually authenticated!");
            return SW_SUCCESS;
        } catch (Exception e) {
            Log.e(TAG, "handleAuthRevResponse error", e);
            return SW_WRONG_PARAMETERS;
        }
    }

    /**
     * 0xD7 — AUTH_GET_SESSION_KEY (PC←Phone)
     * Generates AES-256 session key, encrypts with PC's public key (OAEP),
     * returns 256 bytes.  Advances state to SESSION_ESTABLISHED.
     */
    private byte[] handleAuthGetSessionKey() {
        Log.d(TAG, "handleAuthGetSessionKey");
        if (authState != AuthState.MUTUALLY_AUTHENTICATED) return SW_COMMAND_NOT_ALLOWED;

        try {
            sessionKey = authManager.generateSessionKey();
            Log.i(TAG, "handleAuthGetSessionKey [D7]: session key (all 32 bytes): " + bytesToHex(sessionKey));
            PublicKey pcPub = pcCert.getPublicKey();
            byte[] encrypted = authManager.encryptSessionKeyForPC(pcPub, sessionKey);
            Log.i(TAG, "handleAuthGetSessionKey [D7]: OAEP-encrypted key first 16: "
                    + bytesToHex(Arrays.copyOfRange(encrypted, 0, Math.min(16, encrypted.length))));

            authState = AuthState.SESSION_ESTABLISHED;
            Log.i(TAG, "handleAuthGetSessionKey [D7]: Session key generated and delivered to PC");
            updateNotification("Session key established — file transfer ready");

            byte[] response = new byte[encrypted.length + 2];
            System.arraycopy(encrypted, 0, response, 0, encrypted.length);
            response[encrypted.length]     = SW_SUCCESS[0];
            response[encrypted.length + 1] = SW_SUCCESS[1];
            return response;
        } catch (Exception e) {
            Log.e(TAG, "handleAuthGetSessionKey error", e);
            return SW_WRONG_PARAMETERS;
        }
    }

    // =========================================================================
    // File-transfer APDU handlers (auth-guarded)
    // =========================================================================

    private byte[] handleReadBinaryWithWraparoundFix(byte p1, byte p2, byte[] commandApdu) {
        if (!aidSelected || fileData == null) {
            return SW_COMMAND_NOT_ALLOWED;
        }

        int actualFileOffset = lastFileOffset;
        packetCounter++;

        if (actualFileOffset >= fileData.length) return SW_WRONG_PARAMETERS;

        int available   = fileData.length - actualFileOffset;
        int bytesToRead = Math.min(MAX_PLAIN_CHUNK, available);

        byte[] chunkData = new byte[bytesToRead];
        System.arraycopy(fileData, actualFileOffset, chunkData, 0, bytesToRead);
        lastFileOffset = actualFileOffset + bytesToRead;

        int progressPercent = (lastFileOffset * 100) / fileData.length;
        if (packetCounter % 10 == 0 || progressPercent >= 100) {
            updateNotification("Sending: " + progressPercent + "% (" + lastFileOffset + "/" + fileData.length + ")");
        }

        // SKIP_AUTH: send raw plaintext chunk (no AES-GCM)
        if (SKIP_AUTH) {
            byte[] response = new byte[bytesToRead + 2];
            System.arraycopy(chunkData, 0, response, 0, bytesToRead);
            response[bytesToRead]     = SW_SUCCESS[0];
            response[bytesToRead + 1] = SW_SUCCESS[1];
            Log.d(TAG, String.format("READ BINARY pkt%d: plain=%d offset=%d/%d (no encryption)",
                    packetCounter, bytesToRead, lastFileOffset, fileData.length));
            return response;
        }

        // Encrypt chunk with AES-256-GCM
        try {
            byte[] encrypted = authManager.aesGcmEncrypt(chunkData, sessionKey);
            // encrypted = IV(12) + ciphertext(bytesToRead) + tag(16) = bytesToRead + 28
            byte[] response = new byte[encrypted.length + 2];
            System.arraycopy(encrypted, 0, response, 0, encrypted.length);
            response[encrypted.length]     = SW_SUCCESS[0];
            response[encrypted.length + 1] = SW_SUCCESS[1];
            Log.d(TAG, String.format("READ BINARY pkt%d: plain=%d enc=%d offset=%d/%d",
                    packetCounter, bytesToRead, encrypted.length, lastFileOffset, fileData.length));
            return response;
        } catch (Exception e) {
            Log.e(TAG, "AES-GCM encrypt failed", e);
            return SW_WRONG_PARAMETERS;
        }
    }

    private byte[] handleGetChecksum() {
        if (!aidSelected || fileChecksum == null) return SW_COMMAND_NOT_ALLOWED;
        byte[] response = new byte[fileChecksum.length + 2];
        System.arraycopy(fileChecksum, 0, response, 0, fileChecksum.length);
        response[fileChecksum.length]     = SW_SUCCESS[0];
        response[fileChecksum.length + 1] = SW_SUCCESS[1];
        Log.d(TAG, "Returning checksum: " + bytesToHex(fileChecksum));
        return response;
    }

    private byte[] handleGetFileMetadata() {
        if (!aidSelected) return SW_COMMAND_NOT_ALLOWED;
        String metadata = originalFileName + "\n" + originalFileExtension;
        byte[] mb = metadata.getBytes();
        byte[] response = new byte[mb.length + 2];
        System.arraycopy(mb, 0, response, 0, mb.length);
        response[mb.length]     = SW_SUCCESS[0];
        response[mb.length + 1] = SW_SUCCESS[1];
        return response;
    }

    private byte[] handleSendFileInit(byte[] commandApdu) {
        Log.d(TAG, "=== PROCESSING SEND_FILE_INIT ===");
        updateNotification("Initializing file receive...");
        initializeReceiveDebugLogging();

        if (commandApdu.length < 9) return SW_WRONG_LENGTH;
        int lc = commandApdu[4] & 0xFF;
        if (commandApdu.length < 5 + lc) return SW_WRONG_LENGTH;

        expectedFileSize = ((commandApdu[5] & 0xFF) << 24) | ((commandApdu[6] & 0xFF) << 16)
                | ((commandApdu[7] & 0xFF) << 8) | (commandApdu[8] & 0xFF);

        if (expectedFileSize <= 0 || expectedFileSize > 100 * 1024 * 1024) {
            return SW_WRONG_PARAMETERS;
        }

        incomingFileName      = "received_signed_file";
        incomingFileExtension = ".signed";

        if (lc > 4) {
            try {
                String metadata = new String(commandApdu, 9, lc - 4, "UTF-8");
                String[] parts = metadata.split("\n");
                if (parts.length >= 2) {
                    incomingFileName      = parts[0].trim();
                    incomingFileExtension = parts[1].trim();
                }
                incomingFileName = incomingFileName.replaceAll("[/\\\\]", "_");
            } catch (Exception e) {
                Log.e(TAG, "Error parsing metadata", e);
            }
        }

        try {
            incomingFileBuffer = new byte[expectedFileSize];
        } catch (OutOfMemoryError e) {
            return SW_WRONG_PARAMETERS;
        }

        bytesReceived = 0;
        receivingFile = true;
        updateNotification("Ready to receive: " + expectedFileSize + " bytes");
        return SW_SUCCESS;
    }

    private byte[] handleSendFileData(byte p1, byte p2, byte[] commandApdu) {
        if (!receivingFile || incomingFileBuffer == null) return SW_COMMAND_NOT_ALLOWED;
        if (commandApdu.length < 5) return SW_WRONG_LENGTH;

        int sequenceNumber = ((p1 & 0xFF) << 8) | (p2 & 0xFF);
        int offset = (sequenceNumber - 1) * 230;
        int lc     = commandApdu[4] & 0xFF;
        if (commandApdu.length < 5 + lc) return SW_WRONG_LENGTH;
        if (offset + lc > expectedFileSize || offset + lc > incomingFileBuffer.length) return SW_WRONG_PARAMETERS;

        System.arraycopy(commandApdu, 5, incomingFileBuffer, offset, lc);
        if (offset + lc > bytesReceived) bytesReceived = offset + lc;

        int pct = (bytesReceived * 100) / expectedFileSize;
        if (sequenceNumber % 10 == 0 || pct >= 100) {
            updateNotification("Receiving: " + pct + "% (" + bytesReceived + "/" + expectedFileSize + ")");
        }
        return SW_SUCCESS;
    }

    private byte[] handleSendFileChecksum(byte[] commandApdu) {
        if (!receivingFile) return SW_COMMAND_NOT_ALLOWED;
        if (commandApdu.length < 5) return SW_WRONG_LENGTH;
        int lc = commandApdu[4] & 0xFF;
        if (commandApdu.length < 5 + lc) return SW_WRONG_LENGTH;

        expectedChecksum = new byte[lc];
        System.arraycopy(commandApdu, 5, expectedChecksum, 0, lc);
        return SW_SUCCESS;
    }

    private byte[] handleFinalizeFileTransfer() {
        updateNotification("Finalizing file transfer...");
        if (!receivingFile || incomingFileBuffer == null) return SW_COMMAND_NOT_ALLOWED;

        try {
            if (bytesReceived != expectedFileSize) {
                resetReceiveState();
                return SW_WRONG_PARAMETERS;
            }

            if (expectedChecksum != null) {
                byte[] actual = calculateMD5(incomingFileBuffer, bytesReceived);
                if (!Arrays.equals(expectedChecksum, actual)) {
                    resetReceiveState();
                    closeReceiveDebugLog();
                    return SW_WRONG_PARAMETERS;
                }
            }

            String filename = incomingFileName + incomingFileExtension;
            File outputFile = saveFileToAppropriateLocation(filename, incomingFileBuffer, bytesReceived);

            if (outputFile == null || !outputFile.exists() || outputFile.length() != bytesReceived) {
                resetReceiveState();
                closeReceiveDebugLog();
                return SW_WRONG_PARAMETERS;
            }

            updateNotification("Transfer complete: " + filename);
            Log.i(TAG, "File saved: " + outputFile.getAbsolutePath());
            resetReceiveState();
            closeReceiveDebugLog();
            return SW_SUCCESS;

        } catch (Exception e) {
            Log.e(TAG, "Finalize error", e);
            resetReceiveState();
            closeReceiveDebugLog();
            return SW_WRONG_PARAMETERS;
        }
    }

    // =========================================================================
    // File loading helpers
    // =========================================================================

    private void loadFileForTransfer() {
        try {
            File fileToSend  = new File(getFilesDir(), "file_to_send.bin");
            File metadataFile = new File(getFilesDir(), "file_metadata.txt");

            if (!fileToSend.exists()) { fileData = null; return; }

            try (FileInputStream fis = new FileInputStream(fileToSend)) {
                int size = (int) fileToSend.length();
                fileData = new byte[size];
                int total = 0;
                while (total < size) {
                    int n = fis.read(fileData, total, size - total);
                    if (n == -1) break;
                    total += n;
                }
                if (total != size) { fileData = null; return; }
            }

            fileChecksum = calculateMD5(fileData, fileData.length);

            if (metadataFile.exists()) {
                try (FileInputStream fis = new FileInputStream(metadataFile)) {
                    byte[] mb = new byte[(int) metadataFile.length()];
                    fis.read(mb);
                    String[] parts = new String(mb).split("\n");
                    if (parts.length >= 2) {
                        originalFileName      = parts[0];
                        originalFileExtension = parts[1];
                    }
                }
            }
        } catch (Exception e) {
            Log.e(TAG, "loadFileForTransfer error", e);
            fileData = null; fileChecksum = null;
        }
    }

    // =========================================================================
    // APDU data extraction (handles both short and extended APDU Lc)
    // =========================================================================

    /**
     * Returns the data field of an APDU, supporting both short (Lc ≤ 255)
     * and extended (Lc prefix byte = 0x00 followed by 2-byte Lc) APDUs.
     * Returns null if the APDU is malformed.
     */
    private static byte[] getApduData(byte[] apdu) {
        if (apdu == null || apdu.length < 4) return null;
        if (apdu.length == 4) return new byte[0]; // no data field

        int lcByte = apdu[4] & 0xFF;

        if (lcByte != 0 || apdu.length == 5) {
            // Short APDU: Lc is apdu[4]
            int lc = lcByte;
            if (apdu.length < 5 + lc) return null;
            return Arrays.copyOfRange(apdu, 5, 5 + lc);
        } else {
            // Extended APDU: next 2 bytes are Lc (big-endian)
            if (apdu.length < 7) return null;
            int lc = ((apdu[5] & 0xFF) << 8) | (apdu[6] & 0xFF);
            if (apdu.length < 7 + lc) return null;
            return Arrays.copyOfRange(apdu, 7, 7 + lc);
        }
    }

    // =========================================================================
    // Nonce helper
    // =========================================================================

    /** Increment a big-endian byte array by 1 (treats it as unsigned integer). */
    private static byte[] incrementBytes(byte[] bytes) {
        byte[] result = Arrays.copyOf(bytes, bytes.length);
        for (int i = result.length - 1; i >= 0; i--) {
            if ((result[i] & 0xFF) < 0xFF) { result[i]++; break; }
            result[i] = 0;
        }
        return result;
    }

    // =========================================================================
    // File saving / MD5 / hex utilities
    // =========================================================================

    public File saveFileToAppropriateLocation(String filename, byte[] data, int dataLength) {
        long methodStart = System.currentTimeMillis();
        Log.i(TAG, "[SAVE-0] ENTRY: filename=" + filename + ", dataLength=" + dataLength);
        try {
            Log.i(TAG, "[SAVE-1] SDK_INT=" + Build.VERSION.SDK_INT + ", R=" + Build.VERSION_CODES.R);
            // Android 11+ with MANAGE_EXTERNAL_STORAGE → direct write to public Documents
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && Environment.isExternalStorageManager()) {
                Log.i(TAG, "[SAVE-2a] Trying saveToPublicDownloads (Android 11+)");
                long t1 = System.currentTimeMillis();
                File f = saveToPublicDownloads(filename, data, dataLength);
                long t2 = System.currentTimeMillis();
                Log.i(TAG, "[SAVE-2b] saveToPublicDownloads returned in " + (t2 - t1) + "ms, f=" + (f != null ? f.getAbsolutePath() : "null"));
                if (f != null) return f;
            }
            Log.i(TAG, "[SAVE-3] SDK_INT >= Q? " + (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q));
            // Android 10+ → MediaStore saves to public Documents without special permission
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                Log.i(TAG, "[SAVE-4a] Trying saveViaMediaStore (Android 10+)");
                long t1 = System.currentTimeMillis();
                File f = saveViaMediaStore(filename, data, dataLength);
                long t2 = System.currentTimeMillis();
                Log.i(TAG, "[SAVE-4b] saveViaMediaStore returned in " + (t2 - t1) + "ms, f=" + (f != null ? f.getAbsolutePath() : "null"));
                if (f != null) return f;
            }
            Log.i(TAG, "[SAVE-5] Checking WRITE_EXTERNAL_STORAGE permission");
            // Android 9 and below — use WRITE_EXTERNAL_STORAGE if granted
            if (checkSelfPermission(android.Manifest.permission.WRITE_EXTERNAL_STORAGE)
                    == PackageManager.PERMISSION_GRANTED) {
                Log.i(TAG, "[SAVE-6a] WRITE_EXTERNAL_STORAGE granted, trying saveToPublicDownloads");
                long t1 = System.currentTimeMillis();
                File f = saveToPublicDownloads(filename, data, dataLength);
                long t2 = System.currentTimeMillis();
                Log.i(TAG, "[SAVE-6b] saveToPublicDownloads returned in " + (t2 - t1) + "ms, f=" + (f != null ? f.getAbsolutePath() : "null"));
                if (f != null) return f;
            }
            // Fallback: app-specific directory (never needs a permission)
            Log.i(TAG, "[SAVE-7a] Falling back to saveToAppSpecificDirectory");
            long t1 = System.currentTimeMillis();
            File f = saveToAppSpecificDirectory(filename, data, dataLength);
            long t2 = System.currentTimeMillis();
            Log.i(TAG, "[SAVE-7b] saveToAppSpecificDirectory returned in " + (t2 - t1) + "ms, f=" + (f != null ? f.getAbsolutePath() : "null"));
            Log.i(TAG, "[SAVE-EXIT] Total time: " + (System.currentTimeMillis() - methodStart) + "ms");
            return f;
        } catch (Exception e) {
            Log.e(TAG, "[SAVE-ERROR] saveFileToAppropriateLocation error", e);
            Log.i(TAG, "[SAVE-FALLBACK] Calling saveToAppSpecificDirectory as fallback");
            long t1 = System.currentTimeMillis();
            File f = saveToAppSpecificDirectory(filename, data, dataLength);
            long t2 = System.currentTimeMillis();
            Log.i(TAG, "[SAVE-FALLBACK-DONE] Returned in " + (t2 - t1) + "ms, f=" + (f != null ? f.getAbsolutePath() : "null"));
            return f;
        }
    }

    @TargetApi(Build.VERSION_CODES.Q)
    private File saveViaMediaStore(String filename, byte[] data, int dataLength) {
        long methodStart = System.currentTimeMillis();
        Log.i(TAG, "[MEDIASTORE-0] ENTRY: filename=" + filename + ", dataLength=" + dataLength);
        try {
            Log.i(TAG, "[MEDIASTORE-1] Creating ContentValues");
            long t = System.currentTimeMillis();
            ContentValues values = new ContentValues();
            values.put(MediaStore.MediaColumns.DISPLAY_NAME, filename);
            values.put(MediaStore.MediaColumns.RELATIVE_PATH, Environment.DIRECTORY_DOCUMENTS + "/SecureFileAuth");
            values.put(MediaStore.MediaColumns.MIME_TYPE, "application/octet-stream");
            Log.i(TAG, "[MEDIASTORE-2] ContentValues created in " + (System.currentTimeMillis() - t) + "ms");

            Log.i(TAG, "[MEDIASTORE-3a] Getting ContentResolver");
            t = System.currentTimeMillis();
            ContentResolver resolver = getContentResolver();
            Log.i(TAG, "[MEDIASTORE-3b] ContentResolver obtained in " + (System.currentTimeMillis() - t) + "ms");

            Log.i(TAG, "[MEDIASTORE-4a] Calling resolver.insert()");
            t = System.currentTimeMillis();
            Uri uri = resolver.insert(MediaStore.Files.getContentUri("external"), values);
            Log.i(TAG, "[MEDIASTORE-4b] resolver.insert() returned in " + (System.currentTimeMillis() - t) + "ms, uri=" + (uri != null ? uri.toString() : "null"));
            if (uri == null) { Log.e(TAG, "[MEDIASTORE-ERROR-4c] insert returned null"); return null; }

            Log.i(TAG, "[MEDIASTORE-5a] Opening OutputStream");
            t = System.currentTimeMillis();
            try (OutputStream os = resolver.openOutputStream(uri)) {
                Log.i(TAG, "[MEDIASTORE-5b] OutputStream opened in " + (System.currentTimeMillis() - t) + "ms");
                if (os == null) { Log.e(TAG, "[MEDIASTORE-ERROR-5c] OutputStream is null"); return null; }
                Log.i(TAG, "[MEDIASTORE-6a] Writing " + dataLength + " bytes");
                long t2 = System.currentTimeMillis();
                os.write(data, 0, dataLength);
                Log.i(TAG, "[MEDIASTORE-6b] Write completed in " + (System.currentTimeMillis() - t2) + "ms");
                Log.i(TAG, "[MEDIASTORE-7a] Flushing");
                t2 = System.currentTimeMillis();
                os.flush();
                Log.i(TAG, "[MEDIASTORE-7b] Flush completed in " + (System.currentTimeMillis() - t2) + "ms");
            }

            Log.i(TAG, "[MEDIASTORE-8a] Querying file path from MediaStore");
            t = System.currentTimeMillis();
            // Query the real file path for size/existence verification
            try (Cursor cursor = resolver.query(uri,
                    new String[]{MediaStore.MediaColumns.DATA}, null, null, null)) {
                Log.i(TAG, "[MEDIASTORE-8b] Query completed in " + (System.currentTimeMillis() - t) + "ms");
                if (cursor != null && cursor.moveToFirst()) {
                    String path = cursor.getString(0);
                    Log.i(TAG, "[MEDIASTORE-8c] Got path from cursor: " + (path != null ? path : "null"));
                    if (path != null) {
                        File f = new File(path);
                        Log.i(TAG, "[MEDIASTORE-8d] Checking if file exists: " + f.getAbsolutePath());
                        if (f.exists()) {
                            Log.i(TAG, "[MEDIASTORE-8e] File exists! Returning");
                            Log.i(TAG, "[MEDIASTORE-EXIT] Total time: " + (System.currentTimeMillis() - methodStart) + "ms");
                            return f;
                        }
                    }
                } else {
                    Log.i(TAG, "[MEDIASTORE-8f] Cursor is null or moveToFirst failed");
                }
            }

            Log.i(TAG, "[MEDIASTORE-9a] DATA column not accessible, writing placeholder to internal storage");
            t = System.currentTimeMillis();
            File placeholder = new File(getFilesDir(), filename);
            Log.i(TAG, "[MEDIASTORE-9b] Placeholder path: " + placeholder.getAbsolutePath());
            try (FileOutputStream fos = new FileOutputStream(placeholder)) {
                fos.write(data, 0, dataLength);
                Log.i(TAG, "[MEDIASTORE-9c] Placeholder written in " + (System.currentTimeMillis() - t) + "ms");
            }
            Log.i(TAG, "[MEDIASTORE-EXIT] Total time: " + (System.currentTimeMillis() - methodStart) + "ms");
            return placeholder;
        } catch (Exception e) {
            Log.e(TAG, "[MEDIASTORE-CATCH] Exception caught", e);
            Log.i(TAG, "[MEDIASTORE-EXIT-ERROR] Total time: " + (System.currentTimeMillis() - methodStart) + "ms");
            return null;
        }
    }

    private File saveToPublicDownloads(String filename, byte[] data, int dataLength) {
        long methodStart = System.currentTimeMillis();
        Log.i(TAG, "[PUBLIC-0] ENTRY: filename=" + filename + ", dataLength=" + dataLength);
        try {
            Log.i(TAG, "[PUBLIC-1a] Getting external storage public directory");
            long t = System.currentTimeMillis();
            File dir = new File(Environment.getExternalStoragePublicDirectory(
                    Environment.DIRECTORY_DOCUMENTS), "SecureFileAuth");
            Log.i(TAG, "[PUBLIC-1b] Got dir in " + (System.currentTimeMillis() - t) + "ms: " + dir.getAbsolutePath());

            Log.i(TAG, "[PUBLIC-2a] Checking if dir exists: " + dir.exists());
            t = System.currentTimeMillis();
            if (!dir.exists()) {
                Log.i(TAG, "[PUBLIC-2b] Dir does not exist, creating...");
                dir.mkdirs();
                Log.i(TAG, "[PUBLIC-2c] mkdirs() completed in " + (System.currentTimeMillis() - t) + "ms");
            }

            Log.i(TAG, "[PUBLIC-3] Creating output file: " + filename);
            File out = new File(dir, filename);
            Log.i(TAG, "[PUBLIC-3b] Output path: " + out.getAbsolutePath());

            Log.i(TAG, "[PUBLIC-4a] Creating FileOutputStream");
            t = System.currentTimeMillis();
            try (FileOutputStream fos = new FileOutputStream(out)) {
                Log.i(TAG, "[PUBLIC-4b] FileOutputStream created in " + (System.currentTimeMillis() - t) + "ms");
                Log.i(TAG, "[PUBLIC-5a] Writing " + dataLength + " bytes");
                long t2 = System.currentTimeMillis();
                fos.write(data, 0, dataLength);
                Log.i(TAG, "[PUBLIC-5b] Write completed in " + (System.currentTimeMillis() - t2) + "ms");
            }
            Log.i(TAG, "[PUBLIC-EXIT] Total time: " + (System.currentTimeMillis() - methodStart) + "ms, returning: " + out.getAbsolutePath());
            return out;
        } catch (Exception e) {
            Log.e(TAG, "[PUBLIC-CATCH] saveToPublicDownloads error", e);
            Log.i(TAG, "[PUBLIC-EXIT-ERROR] Total time: " + (System.currentTimeMillis() - methodStart) + "ms");
            return null;
        }
    }

    private File saveToAppSpecificDirectory(String filename, byte[] data, int dataLength) {
        long methodStart = System.currentTimeMillis();
        Log.i(TAG, "[APPDIR-0] ENTRY: filename=" + filename + ", dataLength=" + dataLength);
        try {
            Log.i(TAG, "[APPDIR-1a] Getting external files dir");
            long t = System.currentTimeMillis();
            File appDir = getExternalFilesDir(Environment.DIRECTORY_DOCUMENTS);
            Log.i(TAG, "[APPDIR-1b] Got external files dir in " + (System.currentTimeMillis() - t) + "ms: " + (appDir != null ? appDir.getAbsolutePath() : "null"));

            Log.i(TAG, "[APPDIR-2] Checking if appDir is null");
            if (appDir == null) {
                Log.i(TAG, "[APPDIR-2a] appDir is null, using getFilesDir()");
                appDir = getFilesDir();
                Log.i(TAG, "[APPDIR-2b] getFilesDir() returned: " + appDir.getAbsolutePath());
            }

            Log.i(TAG, "[APPDIR-3] Creating SecureFileAuth subdir");
            File dir = new File(appDir, "SecureFileAuth");
            Log.i(TAG, "[APPDIR-3b] Dir path: " + dir.getAbsolutePath() + ", exists=" + dir.exists());

            Log.i(TAG, "[APPDIR-4a] Checking if dir exists");
            t = System.currentTimeMillis();
            if (!dir.exists()) {
                Log.i(TAG, "[APPDIR-4b] Dir does not exist, calling mkdirs()");
                dir.mkdirs();
                Log.i(TAG, "[APPDIR-4c] mkdirs() completed in " + (System.currentTimeMillis() - t) + "ms");
            }

            Log.i(TAG, "[APPDIR-5] Creating output file");
            File out = new File(dir, filename);
            Log.i(TAG, "[APPDIR-5b] Output path: " + out.getAbsolutePath());

            Log.i(TAG, "[APPDIR-6a] Creating FileOutputStream");
            t = System.currentTimeMillis();
            try (FileOutputStream fos = new FileOutputStream(out)) {
                Log.i(TAG, "[APPDIR-6b] FileOutputStream created in " + (System.currentTimeMillis() - t) + "ms");
                Log.i(TAG, "[APPDIR-7a] Writing " + dataLength + " bytes");
                long t2 = System.currentTimeMillis();
                fos.write(data, 0, dataLength);
                Log.i(TAG, "[APPDIR-7b] Write completed in " + (System.currentTimeMillis() - t2) + "ms");
            }
            Log.i(TAG, "[APPDIR-EXIT] Total time: " + (System.currentTimeMillis() - methodStart) + "ms, returning: " + out.getAbsolutePath());
            return out;
        } catch (Exception e) {
            Log.e(TAG, "[APPDIR-CATCH] saveToAppSpecificDirectory error", e);
            Log.i(TAG, "[APPDIR-EXIT-ERROR] Total time: " + (System.currentTimeMillis() - methodStart) + "ms");
            return null;
        }
    }

    private java.security.MessageDigest md5Digest() {
        try { return java.security.MessageDigest.getInstance("MD5"); }
        catch (Exception e) { throw new RuntimeException(e); }
    }

    public byte[] calculateMD5(byte[] data, int length) {
        try {
            java.security.MessageDigest md = java.security.MessageDigest.getInstance("MD5");
            md.update(data, 0, length);
            return md.digest();
        } catch (Exception e) { return new byte[0]; }
    }

    public String bytesToHex(byte[] bytes) {
        if (bytes == null) return "null";
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) sb.append(String.format("%02X", b));
        return sb.toString();
    }

    // =========================================================================
    // Debug logging (unchanged from original)
    // =========================================================================

    private void safeLogDebug(String message) {
        try {
            if (debugLogWriter != null) { debugLogWriter.write(message + "\n"); debugLogWriter.flush(); }
        } catch (Exception e) { /* ignore */ }
        Log.d(TAG, message);
    }

    private void safeLogReceiveDebug(String message) {
        try {
            if (receiveDebugWriter != null) {
                String ts = new SimpleDateFormat("HH:mm:ss.SSS", Locale.getDefault()).format(new Date());
                receiveDebugWriter.write("[" + ts + "] " + message + "\n");
                receiveDebugWriter.flush();
            }
        } catch (Exception e) { /* ignore */ }
        Log.d(TAG, message);
    }

    private File getAppropriateDebugDirectory() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && Environment.isExternalStorageManager()) {
            return new File(Environment.getExternalStoragePublicDirectory(
                    Environment.DIRECTORY_DOCUMENTS), "SecureFileAuth");
        }
        File appDir = getExternalFilesDir(Environment.DIRECTORY_DOCUMENTS);
        if (appDir != null) return new File(appDir, "SecureFileAuth");
        return new File(getFilesDir(), "SecureFileAuth");
    }

    private void initializeDebugLogging() {
        try {
            String ts = new SimpleDateFormat("yyyyMMdd_HHmmss", Locale.getDefault()).format(new Date());
            File dir = getAppropriateDebugDirectory();
            if (!dir.exists()) dir.mkdirs();
            debugLogPath   = new File(dir, "debug_log_" + ts + ".txt").getAbsolutePath();
            debugLogWriter = new FileWriter(debugLogPath, true);
            debugLogWriter.write("=== ANDROID NFC DEBUG LOG ===\nTimestamp: " + ts
                    + "\nAuth state: " + authState + "\n=================================\n");
            debugLogWriter.flush();
        } catch (Exception e) { Log.e(TAG, "Failed to init debug log", e); }
    }

    private void initializeReceiveDebugLogging() {
        try {
            String ts = new SimpleDateFormat("yyyyMMdd_HHmmss", Locale.getDefault()).format(new Date());
            File dir = getAppropriateDebugDirectory();
            if (!dir.exists()) dir.mkdirs();
            receiveDebugPath   = new File(dir, "receive_debug_" + ts + ".txt").getAbsolutePath();
            receiveDebugWriter = new FileWriter(receiveDebugPath, true);
            receiveDebugWriter.write("=== RECEIVE DEBUG LOG ===\nTimestamp: " + ts + "\n");
            receiveDebugWriter.flush();
        } catch (Exception e) { Log.e(TAG, "Failed to init receive debug log", e); }
    }

    private void closeReceiveDebugLog() {
        try {
            if (receiveDebugWriter != null) {
                receiveDebugWriter.write("=== END ===\n");
                receiveDebugWriter.close();
                receiveDebugWriter = null;
            }
        } catch (Exception e) { Log.e(TAG, "Error closing receive debug log", e); }
    }

    private void resetReceiveState() {
        receivingFile = false; expectedFileSize = 0;
        incomingFileBuffer = null; bytesReceived = 0;
        incomingFileName = ""; incomingFileExtension = ""; expectedChecksum = null;
        if (receiveDebugWriter != null) closeReceiveDebugLog();
        updateNotification("NFC Service Ready");
    }

    // =========================================================================
    // Wi-Fi Direct APDU handler (0xE0 — no auth guard)
    // =========================================================================

    private byte[] handleGetWifiInfo() {
        if (wifiDirectSsid.isEmpty() || wifiDirectPassphrase.isEmpty()) {
            Log.w(TAG, "GET_WIFI_INFO: group not ready yet");
            return SW_COMMAND_NOT_ALLOWED;
        }
        try {
            byte[] ssidBytes = wifiDirectSsid.getBytes("UTF-8");
            byte[] passBytes = wifiDirectPassphrase.getBytes("UTF-8");
            // [ssidLen(1)][ssid][passLen(1)][pass][portHi(1)][portLo(1)][SW 90 00]
            byte[] resp = new byte[1 + ssidBytes.length + 1 + passBytes.length + 2 + 2];
            int idx = 0;
            resp[idx++] = (byte) ssidBytes.length;
            System.arraycopy(ssidBytes, 0, resp, idx, ssidBytes.length);
            idx += ssidBytes.length;
            resp[idx++] = (byte) passBytes.length;
            System.arraycopy(passBytes, 0, resp, idx, passBytes.length);
            idx += passBytes.length;
            resp[idx++] = (byte)((TCP_PORT >> 8) & 0xFF);
            resp[idx++] = (byte)( TCP_PORT       & 0xFF);
            resp[idx++] = SW_SUCCESS[0];
            resp[idx]   = SW_SUCCESS[1];
            Log.i(TAG, "GET_WIFI_INFO → SSID=" + wifiDirectSsid + " port=" + TCP_PORT);

            // START: Detach TCP server from NFC service - start WifiTransferService
            WifiTransferService.setTcpCallback(this);
            Intent wifiServiceIntent = new Intent(this, WifiTransferService.class);
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                startForegroundService(wifiServiceIntent);
            } else {
                startService(wifiServiceIntent);
            }
            Log.i(TAG, "[WIFI-DETACH] WifiTransferService started - TCP will continue after NFC deactivates");

            return resp;
        } catch (Exception e) {
            Log.e(TAG, "handleGetWifiInfo error", e);
            return SW_WRONG_PARAMETERS;
        }
    }

    // =========================================================================
    // Get Transfer Mode APDU handler (0xE2) — return SEND/RECEIVE mode
    // =========================================================================

    private byte[] handleGetTransferMode() {
        Log.i(TAG, "GET_TRANSFER_MODE: returning mode=" + transferMode);
        byte modeByte = (byte)0x00;
        if (transferMode == TransferMode.SEND) {
            modeByte = (byte)0x01;
        } else if (transferMode == TransferMode.RECEIVE) {
            modeByte = (byte)0x02;
        }
        return new byte[]{modeByte, (byte)0x90, (byte)0x00};
    }

    // =========================================================================
    // Phase 2 Ready APDU handler (0xE1) — file selection complete, ready for SIGNED_PAYLOAD
    // =========================================================================

    private byte[] handlePhase2Ready() {
        Log.i(TAG, "[PHASE2-READY] PC signaled: file selection complete, ready for SIGNED_PAYLOAD transfer");
        updateNotification("Phase 2: Ready for signed file transfer");
        // Note: TCP server will close the first connection and prepare for second phase
        // This allows PC to reconnect with a fresh socket for SIGNED_PAYLOAD transfer
        return SW_SUCCESS;
    }

    // =========================================================================
    // CA server discovery (mDNS / NSD)
    // =========================================================================

    /** Returns the last successfully resolved CA host IP, or the compile-time fallback. */
    private String getStoredCaHost() {
        String stored = getSharedPreferences("SLDSPrefs", Context.MODE_PRIVATE)
                .getString("ca_server_ip", null);
        return (stored != null) ? stored : CA_HOST;
    }

    /**
     * Starts NSD discovery for "_slds-ca._tcp".
     * On success the resolved IP is stored in SharedPreferences and registration begins.
     * A fallback timer fires after 8 s to start registration with the stored / default IP
     * in case the server is not advertising mDNS (e.g., zeroconf not installed).
     */
    private void startCaDiscoveryAndRegister() {
        nsdManager = (NsdManager) getSystemService(Context.NSD_SERVICE);

        // Fallback: if discovery hasn't resolved within 8 s, use stored/default IP
        new Handler(Looper.getMainLooper()).postDelayed(() -> {
            if (registrationInProgress && !registrationThreadStarted) {
                Log.w(TAG, "mDNS discovery timed out — using stored/default CA host");
                stopCaDiscovery();
                fireRegistrationThread(getStoredCaHost());
            }
        }, 8000);

        nsdDiscoveryListener = new NsdManager.DiscoveryListener() {
            @Override public void onDiscoveryStarted(String serviceType) {
                Log.i(TAG, "NSD: discovery started for " + serviceType);
            }
            @Override public void onStartDiscoveryFailed(String serviceType, int errorCode) {
                Log.w(TAG, "NSD: start discovery failed (err=" + errorCode + ") — using fallback");
                fireRegistrationThread(getStoredCaHost());
            }
            @Override public void onServiceFound(NsdServiceInfo info) {
                Log.i(TAG, "NSD: found service " + info.getServiceName());
                nsdManager.resolveService(info, new NsdManager.ResolveListener() {
                    @Override public void onResolveFailed(NsdServiceInfo i, int err) {
                        Log.w(TAG, "NSD: resolve failed (err=" + err + ")");
                    }
                    @Override public void onServiceResolved(NsdServiceInfo resolved) {
                        String ip = resolved.getHost().getHostAddress();
                        Log.i(TAG, "NSD: resolved CA server at " + ip);
                        getSharedPreferences("SLDSPrefs", Context.MODE_PRIVATE)
                                .edit().putString("ca_server_ip", ip).apply();
                        stopCaDiscovery();
                        fireRegistrationThread(ip);
                    }
                });
            }
            @Override public void onServiceLost(NsdServiceInfo info) {}
            @Override public void onDiscoveryStopped(String serviceType) {}
            @Override public void onStopDiscoveryFailed(String serviceType, int errorCode) {}
        };

        nsdManager.discoverServices("_slds-ca._tcp", NsdManager.PROTOCOL_DNS_SD,
                nsdDiscoveryListener);
    }

    /** Starts the registration background thread exactly once. */
    private void fireRegistrationThread(String host) {
        synchronized (this) {
            if (registrationThreadStarted) return;
            registrationThreadStarted = true;
        }
        Log.i(TAG, "Starting CA registration with host: " + host);
        new Thread(() -> {
            boolean ok = authManager.register(host);
            if (ok) {
                // Persist the working IP for future registrations
                getSharedPreferences("SLDSPrefs", Context.MODE_PRIVATE)
                        .edit().putString("ca_server_ip", host).apply();
            }
            registrationOk         = ok;
            registrationDone       = true;
            registrationInProgress = false;
            Log.i(TAG, "Startup CA registration via " + host + ": " + (ok ? "SUCCESS" : "FAILED"));
        }, "startup-ca-reg").start();
    }

    private void stopCaDiscovery() {
        if (nsdManager != null && nsdDiscoveryListener != null) {
            try { nsdManager.stopServiceDiscovery(nsdDiscoveryListener); } catch (Exception ignored) {}
            nsdDiscoveryListener = null;
        }
    }

    // =========================================================================
    // Wi-Fi Direct group management
    // =========================================================================

    private void createWifiDirectGroup() {
        if (serviceDestroyed || wifiP2pManager == null || wifiP2pChannel == null) return;

        wifiP2pManager.createGroup(wifiP2pChannel, new WifiP2pManager.ActionListener() {
            @Override
            public void onSuccess() {
                Log.i(TAG, "Wi-Fi Direct createGroup succeeded, requesting info...");
                requestWifiGroupInfo();
            }

            @Override
            public void onFailure(int reason) {
                Log.w(TAG, "Wi-Fi Direct createGroup failed (reason=" + reason + "), retrying in 3s...");
                new Handler(Looper.getMainLooper()).postDelayed(() -> {
                    if (!serviceDestroyed) createWifiDirectGroup();
                }, 3000);
            }
        });
    }

    private void requestWifiGroupInfo() {
        if (serviceDestroyed || wifiP2pManager == null || wifiP2pChannel == null) return;

        wifiP2pManager.requestGroupInfo(wifiP2pChannel, new WifiP2pManager.GroupInfoListener() {
            @Override
            public void onGroupInfoAvailable(WifiP2pGroup group) {
                if (serviceDestroyed) return;
                if (group != null) {
                    wifiDirectSsid       = group.getNetworkName();
                    wifiDirectPassphrase = group.getPassphrase();
                    Log.i(TAG, "Wi-Fi Direct group ready. SSID=" + wifiDirectSsid);
                    updateNotification("Wi-Fi Direct ready: " + wifiDirectSsid);
                    // Notify MainActivity via SharedPreferences
                    getSharedPreferences("SLDSPrefs", Context.MODE_PRIVATE)
                            .edit().putString("wifi_direct_ssid", wifiDirectSsid).apply();
                } else {
                    Log.w(TAG, "Group info null, retrying in 2s...");
                    new Handler(Looper.getMainLooper()).postDelayed(() -> {
                        if (!serviceDestroyed) requestWifiGroupInfo();
                    }, 2000);
                }
            }
        });
    }

    // =========================================================================
    // TCP server
    // =========================================================================


    /** Read exactly {@code len} bytes from {@code in} into {@code buf}. */
    public void readFully(InputStream in, byte[] buf) throws IOException {
        int total = 0;
        while (total < buf.length) {
            int n = in.read(buf, total, buf.length - total);
            if (n == -1) throw new IOException("Stream closed before " + buf.length + " bytes read");
            total += n;
        }
    }

    public void readFully(InputStream in, byte[] buf, int offset, int len) throws IOException {
        int total = 0;
        while (total < len) {
            int n = in.read(buf, offset + total, len - total);
            if (n == -1) throw new IOException("Stream closed before " + len + " bytes read");
            total += n;
        }
    }

    // =========================================================================
    // NFC lifecycle callbacks
    // =========================================================================

    @Override
    public void onDeactivated(int reason) {
        Log.d(TAG, "NFC deactivated: " + reason);
        updateNotification("NFC connection lost");

        try {
            if (debugLogWriter != null) {
                debugLogWriter.write("NFC deactivated. Reason: " + reason + "\n=== END ===\n");
                debugLogWriter.close();
                debugLogWriter = null;
            }
            if (receiveDebugWriter != null) closeReceiveDebugLog();
        } catch (Exception e) { Log.e(TAG, "Error closing debug files", e); }

        // Reset session — require re-auth next time
        aidSelected    = false;
        packetCounter  = 0;
        lastFileOffset = 0;
        authState      = AuthState.IDLE;
        sessionKey     = null;
        nonce_PC       = null;
        nonce_Phone    = null;
        pcCert         = null;
        pcCertBuffer   = null;
        d2Buffer       = null;
        d6Buffer       = null;
        resetReceiveState();
    }

    @Override
    public void onDestroy() {
        super.onDestroy();
        serviceDestroyed = true; // stop any pending postDelayed callbacks from re-opening resources
        stopCaDiscovery();
        // Remove Wi-Fi Direct group
        if (wifiP2pManager != null && wifiP2pChannel != null) {
            wifiP2pManager.removeGroup(wifiP2pChannel, null);
        }
        try {
            if (debugLogWriter   != null) debugLogWriter.close();
            if (receiveDebugWriter != null) receiveDebugWriter.close();
        } catch (Exception e) { Log.e(TAG, "Error cleaning up", e); }
        Log.d(TAG, "MyHostApduService destroyed");
    }

    @Override
    public void log(String tag, String message) {
        Log.i(tag, message);
    }

    @Override
    public void showToast(String message) {
        Handler handler = new Handler(Looper.getMainLooper());
        handler.post(() -> android.widget.Toast.makeText(MyHostApduService.this, message, android.widget.Toast.LENGTH_LONG).show());
    }
}
