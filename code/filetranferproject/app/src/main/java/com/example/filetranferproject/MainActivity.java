package com.example.filetranferproject;

import android.app.Activity;
import android.content.ComponentName;
import android.content.Intent;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.database.Cursor;
import android.net.Uri;
import android.net.nsd.NsdManager;
import android.net.nsd.NsdServiceInfo;
import android.nfc.NfcAdapter;
import android.nfc.cardemulation.CardEmulation;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.os.Handler;
import android.os.Looper;
import android.provider.OpenableColumns;
import android.provider.Settings;
import android.util.Log;
import android.widget.Button;
import android.widget.TextView;
import android.widget.Toast;

import androidx.annotation.Nullable;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.app.ActivityCompat;
import androidx.core.content.ContextCompat;
import androidx.documentfile.provider.DocumentFile;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

import android.graphics.Color;
import android.view.View;

import android.content.SharedPreferences;

import android.Manifest;

public class MainActivity extends AppCompatActivity {

    private static final String TAG = "MainActivity";
    private static final int FILE_SELECT_CODE = 456;
    private static final int VERIFY_PDF_CODE  = 457;
    private static final int PERMISSION_REQUEST_CODE = 101;
    private static final int MANAGE_EXTERNAL_STORAGE_REQUEST = 102;

    /** Fallback CA host — used only when no IP has been discovered/stored yet. */
    private static final String CA_HOST_FALLBACK = "192.168.1.37";

    private static final String PREFS_NAME = "SLDSPrefs";
    private static final String PREF_REGISTERED = "ca_registered";

    private TextView statusText;
    private TextView authStatusText;
    private TextView caStatusText;
    private TextView fileInfoText;
    private TextView wifiStatusText;
    private TextView receivedFileText;
    private Button selectFileButton;
    private Button sendFileButton;
    private Button receiveFileButton;
    private Button checkReceivedButton;
    private Button verifySignatureButton;
    private TextView verifyResultText;
    private NfcAdapter nfcAdapter;
    private Handler uiHandler;

    // mDNS / NSD discovery
    private NsdManager nsdManager;
    private NsdManager.DiscoveryListener nsdDiscoveryListener;
    private volatile boolean nsdDiscoveryFired = false;

    // Store file metadata
    private String originalFileName;
    private String originalFileExtension;
    private byte[] fileData;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);

        uiHandler = new Handler(Looper.getMainLooper());

        // Request necessary permissions for file access
        requestRequiredPermissions();

        // Initialize UI components
        statusText      = findViewById(R.id.statusText);
        authStatusText  = findViewById(R.id.authStatusText);
        caStatusText    = findViewById(R.id.caStatusText);
        fileInfoText    = findViewById(R.id.fileInfoText);
        wifiStatusText  = findViewById(R.id.wifiStatusText);
        receivedFileText    = findViewById(R.id.receivedFileText);
        selectFileButton       = findViewById(R.id.selectFileButton);
        sendFileButton         = findViewById(R.id.sendFileButton);
        receiveFileButton      = findViewById(R.id.receiveFileButton);
        checkReceivedButton    = findViewById(R.id.checkReceivedButton);
        verifySignatureButton  = findViewById(R.id.verifySignatureButton);
        verifyResultText       = findViewById(R.id.verifyResultText);

        updateAuthStatus("Auth: Will register on first NFC tap");

        // Check NFC availability
        nfcAdapter = NfcAdapter.getDefaultAdapter(this);
        if (nfcAdapter == null) {
            updateStatus("NFC not available");
            Toast.makeText(this, "NFC not available on this device", Toast.LENGTH_LONG).show();
            return;
        }

        // Check if NFC is enabled
        if (!nfcAdapter.isEnabled()) {
            updateStatus("NFC disabled");
            Toast.makeText(this, "Please enable NFC in settings", Toast.LENGTH_LONG).show();
            // Prompt user to enable NFC
            startActivity(new Intent(Settings.ACTION_NFC_SETTINGS));
        } else {
            updateStatus("NFC ready");
        }

        // Set up file selection
        selectFileButton.setOnClickListener(v -> selectFile());

        // Set up send file button
        sendFileButton.setOnClickListener(v -> {
            if (fileData == null || fileData.length == 0) {
                selectFile();  // Open file picker if no file selected
            }
            if (fileData != null && fileData.length > 0) {
                MyHostApduService.transferMode = MyHostApduService.TransferMode.SEND;
                Toast.makeText(this, "Ready to send — tap NFC", Toast.LENGTH_SHORT).show();
            }
        });

        // Set up receive file button
        receiveFileButton.setOnClickListener(v -> {
            MyHostApduService.transferMode = MyHostApduService.TransferMode.RECEIVE;
            Toast.makeText(this, "Ready to receive — tap NFC", Toast.LENGTH_SHORT).show();
        });

        // Set up received file checking
        checkReceivedButton.setOnClickListener(v -> checkReceivedFiles());

        // Set up PDF signature verification
        verifySignatureButton.setOnClickListener(v -> {
            Intent intent = new Intent(Intent.ACTION_GET_CONTENT);
            intent.setType("application/pdf");
            intent.addCategory(Intent.CATEGORY_OPENABLE);
            intent.putExtra(Intent.EXTRA_LOCAL_ONLY, true);
            try {
                startActivityForResult(
                    Intent.createChooser(intent, "Select signed PDF to verify"),
                    VERIFY_PDF_CODE);
            } catch (Exception ex) {
                Toast.makeText(this, "File manager not found", Toast.LENGTH_SHORT).show();
            }
        });

        // Check for received files on startup
        checkReceivedFiles();

        // Start CA discovery and registration if not already done
        triggerCaRegistrationIfNeeded();
    }

    private static final int WIFI_DIRECT_PERMISSION_REQUEST = 103;

    private void requestRequiredPermissions() {
        // Request Wi-Fi Direct permissions first (they are needed before NFC tap)
        requestWifiDirectPermissions();

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) { // Android 14+
            // For Android 14+, request specific permissions
            String[] permissions = {
                    Manifest.permission.READ_MEDIA_IMAGES,
                    Manifest.permission.READ_MEDIA_VIDEO,
                    Manifest.permission.READ_MEDIA_AUDIO,
                    Manifest.permission.READ_MEDIA_VISUAL_USER_SELECTED
            };

            List<String> permissionsToRequest = new ArrayList<>();
            for (String permission : permissions) {
                if (ContextCompat.checkSelfPermission(this, permission) != PackageManager.PERMISSION_GRANTED) {
                    permissionsToRequest.add(permission);
                }
            }

            if (!permissionsToRequest.isEmpty()) {
                ActivityCompat.requestPermissions(this,
                        permissionsToRequest.toArray(new String[0]), PERMISSION_REQUEST_CODE);
            } else {
                checkManageExternalStorage();
            }

        } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) { // Android 13
            String[] permissions = {
                    Manifest.permission.READ_MEDIA_IMAGES,
                    Manifest.permission.READ_MEDIA_VIDEO,
                    Manifest.permission.READ_MEDIA_AUDIO
            };

            List<String> permissionsToRequest = new ArrayList<>();
            for (String permission : permissions) {
                if (ContextCompat.checkSelfPermission(this, permission) != PackageManager.PERMISSION_GRANTED) {
                    permissionsToRequest.add(permission);
                }
            }

            if (!permissionsToRequest.isEmpty()) {
                ActivityCompat.requestPermissions(this,
                        permissionsToRequest.toArray(new String[0]), PERMISSION_REQUEST_CODE);
            } else {
                testFolderCreation();
            }
        } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) { // Android 6-12
            if (ContextCompat.checkSelfPermission(this, Manifest.permission.WRITE_EXTERNAL_STORAGE)
                    != PackageManager.PERMISSION_GRANTED ||
                    ContextCompat.checkSelfPermission(this, Manifest.permission.READ_EXTERNAL_STORAGE)
                            != PackageManager.PERMISSION_GRANTED) {

                ActivityCompat.requestPermissions(this,
                        new String[]{
                                Manifest.permission.WRITE_EXTERNAL_STORAGE,
                                Manifest.permission.READ_EXTERNAL_STORAGE
                        },
                        PERMISSION_REQUEST_CODE);
            } else {
                testFolderCreation();
            }
        } else {
            testFolderCreation();
        }
    }

    private void requestWifiDirectPermissions() {
        List<String> toRequest = new ArrayList<>();
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) { // Android 13+
            if (ContextCompat.checkSelfPermission(this, Manifest.permission.NEARBY_WIFI_DEVICES)
                    != PackageManager.PERMISSION_GRANTED) {
                toRequest.add(Manifest.permission.NEARBY_WIFI_DEVICES);
            }
        }
        // ACCESS_FINE_LOCATION needed for Wi-Fi Direct on Android 6–12
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
            if (ContextCompat.checkSelfPermission(this, Manifest.permission.ACCESS_FINE_LOCATION)
                    != PackageManager.PERMISSION_GRANTED) {
                toRequest.add(Manifest.permission.ACCESS_FINE_LOCATION);
            }
        }
        if (!toRequest.isEmpty()) {
            ActivityCompat.requestPermissions(this,
                    toRequest.toArray(new String[0]), WIFI_DIRECT_PERMISSION_REQUEST);
        }
    }

    private void updateWifiStatus(String status) {
        if (wifiStatusText != null) {
            wifiStatusText.setText("WiFi Status: " + status);
        }
    }

    private void checkWifiDirectGroupStatus() {
        String ssid = getSharedPreferences("SLDSPrefs", MODE_PRIVATE)
                .getString("wifi_direct_ssid", null);
        if (ssid != null && !ssid.isEmpty()) {
            updateWifiStatus("Group ready — SSID: " + ssid);
        } else {
            updateWifiStatus("Waiting for Wi-Fi Direct group...");
        }
    }

    private void checkManageExternalStorage() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            if (!Environment.isExternalStorageManager()) {
                Toast.makeText(this, "For full file access on Android 14+, please grant 'All files access' permission",
                        Toast.LENGTH_LONG).show();

                // Show dialog explaining why we need this permission
                new androidx.appcompat.app.AlertDialog.Builder(this)
                        .setTitle("Storage Permission Required")
                        .setMessage("This app needs access to all files to save received signed files to your Downloads folder. This is required for the file transfer functionality.")
                        .setPositiveButton("Grant Permission", (dialog, which) -> {
                            try {
                                Intent intent = new Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION);
                                startActivityForResult(intent, MANAGE_EXTERNAL_STORAGE_REQUEST);
                            } catch (Exception e) {
                                Intent intent = new Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION);
                                intent.setData(Uri.parse("package:" + getPackageName()));
                                startActivityForResult(intent, MANAGE_EXTERNAL_STORAGE_REQUEST);
                            }
                        })
                        .setNegativeButton("Skip", (dialog, which) -> {
                            Toast.makeText(this, "Files will be saved to app-specific directory", Toast.LENGTH_SHORT).show();
                            testFolderCreation();
                        })
                        .show();
            } else {
                testFolderCreation();
            }
        } else {
            testFolderCreation();
        }
    }

    private void testFolderCreation() {
        try {
            File testDir = getAppropriateDirectory();

            Log.d(TAG, "Testing folder creation at: " + testDir.getAbsolutePath());

            if (!testDir.exists()) {
                boolean created = testDir.mkdirs();
                Log.d(TAG, "Folder creation result: " + created);

                if (created) {
                    Toast.makeText(this, "Storage ready: " + testDir.getAbsolutePath(), Toast.LENGTH_SHORT).show();
                    testFileWritePermission(testDir);
                } else {
                    Toast.makeText(this, "Could not create directory, using internal storage", Toast.LENGTH_LONG).show();
                }
            } else {
                Toast.makeText(this, "Storage ready", Toast.LENGTH_SHORT).show();
                testFileWritePermission(testDir);
            }

        } catch (Exception e) {
            Log.e(TAG, "Error testing folder creation", e);
            Toast.makeText(this, "Storage access error: " + e.getMessage(), Toast.LENGTH_LONG).show();
        }
    }

    private File getAppropriateDirectory() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && Environment.isExternalStorageManager()) {
            // Android 11+ with MANAGE_EXTERNAL_STORAGE — public Documents (matches saveToPublicDownloads)
            return new File(Environment.getExternalStoragePublicDirectory(
                    Environment.DIRECTORY_DOCUMENTS), "SecureFileAuth");
        } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            // Android 10 — app-specific external dir (matches saveToAppSpecificDirectory fallback)
            File appDir = getExternalFilesDir(Environment.DIRECTORY_DOCUMENTS);
            if (appDir != null) return new File(appDir, "SecureFileAuth");
        } else if (ContextCompat.checkSelfPermission(this, Manifest.permission.WRITE_EXTERNAL_STORAGE)
                == PackageManager.PERMISSION_GRANTED) {
            // Android 6–9 with WRITE_EXTERNAL_STORAGE — public Documents (matches saveToPublicDownloads)
            return new File(Environment.getExternalStoragePublicDirectory(
                    Environment.DIRECTORY_DOCUMENTS), "SecureFileAuth");
        }
        return new File(getFilesDir(), "SecureFileAuth");
    }

    private void testFileWritePermission(File directory) {
        try {
            File testFile = new File(directory, "test_write.tmp");
            try (FileOutputStream fos = new FileOutputStream(testFile)) {
                fos.write("Test file write".getBytes());
                fos.flush();
            }

            if (testFile.exists()) {
                testFile.delete();
                Log.d(TAG, "Write permission test successful");
            }
        } catch (Exception e) {
            Log.e(TAG, "Write permission test failed", e);
            Toast.makeText(this, "Write permission issue: " + e.getMessage(), Toast.LENGTH_LONG).show();
        }
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);

        if (requestCode == PERMISSION_REQUEST_CODE) {
            boolean allPermissionsGranted = true;
            for (int result : grantResults) {
                if (result != PackageManager.PERMISSION_GRANTED) {
                    allPermissionsGranted = false;
                    break;
                }
            }

            if (allPermissionsGranted) {
                Toast.makeText(this, "Media permissions granted", Toast.LENGTH_SHORT).show();
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    checkManageExternalStorage();
                } else {
                    testFolderCreation();
                }
            } else {
                Toast.makeText(this, "Some permissions denied. File access may be limited.", Toast.LENGTH_LONG).show();
                testFolderCreation();
            }
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, @Nullable Intent data) {
        super.onActivityResult(requestCode, resultCode, data);

        if (requestCode == MANAGE_EXTERNAL_STORAGE_REQUEST) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                if (Environment.isExternalStorageManager()) {
                    Toast.makeText(this, "All files access granted", Toast.LENGTH_SHORT).show();
                } else {
                    Toast.makeText(this, "All files access denied. Using app-specific directory.", Toast.LENGTH_LONG).show();
                }
            }
            testFolderCreation();
            return;
        }

        if (requestCode == VERIFY_PDF_CODE && resultCode == Activity.RESULT_OK && data != null) {
            verifyResultText.setVisibility(View.VISIBLE);
            verifyResultText.setText("Verifying...");
            verifyResultText.setTextColor(Color.GRAY);
            verifyPdfSignature(data.getData());
            return;
        }

        if (requestCode == FILE_SELECT_CODE && resultCode == Activity.RESULT_OK && data != null) {
            Uri selectedFileUri = data.getData();

            try {
                // Get file metadata
                originalFileName = getFileName(selectedFileUri);
                originalFileExtension = getFileExtension(originalFileName);

                // Read file into byte array
                fileData = readFileToByteArray(selectedFileUri);

                if (fileData == null || fileData.length == 0) {
                    throw new Exception("Failed to read file data");
                }

                // Validate file size (limit to 50MB for safety)
                if (fileData.length > 50 * 1024 * 1024) {
                    throw new Exception("File too large. Maximum size is 50MB.");
                }

                // Store file metadata — write base name WITHOUT extension on line 1,
                // extension on line 2, so the PC can reconstruct the name unambiguously.
                File metadataFile = new File(getFilesDir(), "file_metadata.txt");
                try (FileOutputStream out = new FileOutputStream(metadataFile)) {
                    String baseName = originalFileName;
                    if (!originalFileExtension.isEmpty() && baseName.endsWith(originalFileExtension)) {
                        baseName = baseName.substring(0, baseName.length() - originalFileExtension.length());
                    }
                    String metadata = baseName + "\n" + originalFileExtension;
                    out.write(metadata.getBytes());
                }

                // Save byte array to file for service to access
                saveByteArrayToFile(fileData);

                // Calculate MD5 checksum
                String md5Hash = calculateMD5(fileData);

                // Update UI
                fileInfoText.setText("File ready: " + originalFileName +
                        "\nSize: " + fileData.length + " bytes" +
                        "\nExtension: " + originalFileExtension +
                        "\nMD5: " + md5Hash);

                updateStatus("File ready - Connect to reader");
                Toast.makeText(this, "File ready for transfer", Toast.LENGTH_SHORT).show();

                Log.i(TAG, "Loaded " + fileData.length + " bytes into memory");
                Log.i(TAG, "Original filename: " + originalFileName + ", Extension: " + originalFileExtension);
                Log.i(TAG, "MD5: " + md5Hash);

            } catch (Exception e) {
                Log.e(TAG, "File read error: " + e.getMessage(), e);
                Toast.makeText(this, "Error preparing file: " + e.getMessage(), Toast.LENGTH_SHORT).show();
            }
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (nfcAdapter != null && nfcAdapter.isEnabled()) {
            updateStatus("NFC ready" + (fileData != null ? " - File loaded" : ""));
            setupDefaultService();
        } else if (nfcAdapter != null && !nfcAdapter.isEnabled()) {
            updateStatus("NFC disabled - Please enable in settings");
        }

        // Check Wi-Fi Direct group status from service
        checkWifiDirectGroupStatus();

        // Check for new received files
        checkReceivedFiles();
    }

    private void setupDefaultService() {
        try {
            // Verify service is in manifest
            verifyServiceInManifest();

            CardEmulation cardEmulation = CardEmulation.getInstance(nfcAdapter);
            ComponentName serviceComponent = new ComponentName(getPackageName(),
                    getPackageName() + ".MyHostApduService");

            // For Android 13+, ensure the service is properly registered
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                // Clear any previous preference and set again
                cardEmulation.unsetOffHostForService(serviceComponent);
            }

            boolean result = cardEmulation.setPreferredService(this, serviceComponent);
            Log.d(TAG, "NFC service set as preferred: " + result);

            if (!result) {
                Toast.makeText(this, "Failed to set NFC service as preferred. Check NFC settings.", Toast.LENGTH_LONG).show();
            }

            // Add debug info
            debugNfcService();

        } catch (Exception e) {
            Toast.makeText(this, "Failed to set service: " + e.getMessage(), Toast.LENGTH_SHORT).show();
            Log.e(TAG, "Failed to set service", e);
        }
    }

    private void selectFile() {
        // ACTION_GET_CONTENT lets the full "My Files" app open on Samsung devices
        // and returns content URIs that are readable via content resolver on all
        // Android versions, avoiding the "no such file or directory" ENOENT error
        // that ACTION_OPEN_DOCUMENT can produce with raw: URIs on Android 13+.
        Intent intent = new Intent(Intent.ACTION_GET_CONTENT);
        intent.setType("*/*");
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.putExtra(Intent.EXTRA_LOCAL_ONLY, true);

        try {
            startActivityForResult(Intent.createChooser(intent, "Select a file"), FILE_SELECT_CODE);
        } catch (Exception ex) {
            Toast.makeText(this, "File manager not found", Toast.LENGTH_SHORT).show();
            Log.e(TAG, "Error launching file chooser", ex);
        }
    }

    private void verifyServiceInManifest() {
        try {
            PackageManager pm = getPackageManager();
            PackageInfo packageInfo = pm.getPackageInfo(getPackageName(),
                    Build.VERSION.SDK_INT >= Build.VERSION_CODES.N ?
                            PackageManager.GET_SERVICES | PackageManager.MATCH_DISABLED_COMPONENTS :
                            PackageManager.GET_SERVICES);

            Log.d(TAG, "=== MANIFEST SERVICES DEBUG ===");
            if (packageInfo.services != null) {
                for (ServiceInfo service : packageInfo.services) {
                    Log.d(TAG, "Found service: " + service.name);
                    if (service.name.contains("MyHostApduService")) {
                        Log.d(TAG, "✓ MyHostApduService found in manifest");
                        Log.d(TAG, "  Exported: " + service.exported);
                        Log.d(TAG, "  Enabled: " + service.enabled);
                        Log.d(TAG, "  Permission: " + service.permission);
                    }
                }
            } else {
                Log.w(TAG, "No services found in manifest");
            }
        } catch (Exception e) {
            Log.e(TAG, "Error checking manifest services", e);
        }
    }

    private void debugNfcService() {
        try {
            CardEmulation cardEmulation = CardEmulation.getInstance(nfcAdapter);
            ComponentName serviceComponent = new ComponentName(getPackageName(),
                    getPackageName() + ".MyHostApduService");

            Log.d(TAG, "=== NFC SERVICE DEBUG ===");
            Log.d(TAG, "Service component: " + serviceComponent.toString());
            Log.d(TAG, "Package name: " + getPackageName());
            Log.d(TAG, "Full service name: " + serviceComponent.getClassName());

            // Check if service is registered for "other" category
            List<String> aids = cardEmulation.getAidsForService(serviceComponent, CardEmulation.CATEGORY_OTHER);
            Log.d(TAG, "Registered AIDs (OTHER): " + (aids != null ? aids.toString() : "null"));
            Log.d(TAG, "Number of registered AIDs: " + (aids != null ? aids.size() : 0));

            // Display summary
            String message = "AIDs registered: " + (aids != null ? aids.size() : 0);
            Toast.makeText(this, message, Toast.LENGTH_SHORT).show();

        } catch (Exception e) {
            Log.e(TAG, "Error debugging NFC service", e);
            Toast.makeText(this, "NFC debug error: " + e.getMessage(), Toast.LENGTH_LONG).show();
        }
    }

    private void checkReceivedFiles() {
        try {
            File appDir = getAppropriateDirectory();

            if (appDir.exists()) {
                File[] files = appDir.listFiles();
                if (files != null) {
                    // Sort descending by last-modified (newest first)
                    java.util.Arrays.sort(files, (a, b) -> Long.compare(b.lastModified(), a.lastModified()));

                    StringBuilder signedFiles = new StringBuilder();
                    boolean hasSignedFiles = false;

                    for (File file : files) {
                        if (file.getName().contains("_signed_") || file.getName().contains("signed")) {
                            hasSignedFiles = true;
                            long fileSize = file.length();

                            signedFiles.append("• ").append(file.getName())
                                    .append(" (").append(fileSize).append(" bytes)\n")
                                    .append("   ").append(new java.util.Date(file.lastModified())).append("\n\n");
                        }
                    }

                    if (hasSignedFiles) {
                        receivedFileText.setText("Signed files found:\n" + signedFiles.toString());
                    } else {
                        receivedFileText.setText("No signed files received yet.\nFiles will be saved to:\n" +
                                appDir.getAbsolutePath());
                    }
                }
            } else {
                receivedFileText.setText("Storage directory not yet created.\nFiles will be saved to:\n" +
                        appDir.getAbsolutePath());
            }

        } catch (Exception e) {
            Log.e(TAG, "Error checking received files", e);
            receivedFileText.setText("Error checking received files: " + e.getMessage());
        }
    }

    // Read file into byte array with better error handling
    private byte[] readFileToByteArray(Uri uri) throws IOException {
        try (InputStream inputStream = getContentResolver().openInputStream(uri);
             ByteArrayOutputStream buffer = new ByteArrayOutputStream()) {

            if (inputStream == null) {
                throw new IOException("Failed to open input stream");
            }

            int bytesRead;
            byte[] data = new byte[8192];

            while ((bytesRead = inputStream.read(data, 0, data.length)) != -1) {
                buffer.write(data, 0, bytesRead);
            }

            buffer.flush();
            return buffer.toByteArray();
        }
    }

    // Save byte array to file
    private void saveByteArrayToFile(byte[] data) throws IOException {
        File fileToSend = new File(getFilesDir(), "file_to_send.bin");

        if (fileToSend.exists()) {
            fileToSend.delete();
        }

        try (FileOutputStream fos = new FileOutputStream(fileToSend)) {
            fos.write(data);
            fos.flush();
        }
    }

    // Calculate MD5 checksum
    private String calculateMD5(byte[] data) {
        try {
            MessageDigest digest = MessageDigest.getInstance("MD5");
            digest.update(data);
            byte[] md5sum = digest.digest();

            StringBuilder hexString = new StringBuilder();
            for (byte b : md5sum) {
                hexString.append(String.format("%02X", b));
            }

            return hexString.toString();
        } catch (Exception e) {
            Log.e(TAG, "MD5 calculation error: " + e.getMessage(), e);
            return "Error calculating MD5";
        }
    }

    // Get filename from URI with better error handling
    private String getFileName(Uri uri) {
        String result = null;

        if (uri.getScheme().equals("content")) {
            try (Cursor cursor = getContentResolver().query(uri, null, null, null, null)) {
                if (cursor != null && cursor.moveToFirst()) {
                    int nameIndex = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME);
                    if (nameIndex >= 0) {
                        result = cursor.getString(nameIndex);
                    }
                }
            } catch (Exception e) {
                Log.e(TAG, "Error getting filename", e);
            }
        }

        if (result == null) {
            result = uri.getPath();
            if (result != null) {
                int cut = result.lastIndexOf('/');
                if (cut != -1) {
                    result = result.substring(cut + 1);
                }
            }
        }

        return result != null ? result : "unknown_file";
    }

    // Get file extension
    private String getFileExtension(String fileName) {
        if (fileName == null) return "";
        int lastDot = fileName.lastIndexOf('.');
        if (lastDot >= 0) {
            return fileName.substring(lastDot);
        } else {
            return "";
        }
    }

    // -------------------------------------------------------------------------
    // PDF Signature Verification
    // -------------------------------------------------------------------------

    private void verifyPdfSignature(Uri uri) {
        new Thread(() -> {
            try {
                // Reject blob: URIs (WhatsApp Web browser downloads — not readable on Android)
                if (uri.getScheme() != null && uri.getScheme().equals("blob")) {
                    showVerifyResult(false,
                            "Cannot read blob: URL.\n" +
                            "Save the file to your Downloads folder first,\n" +
                            "then pick it from there.");
                    return;
                }

                // 1. Read entire PDF into memory
                byte[] pdf = readUriToBytes(uri);
                String pdfLatin = new String(pdf, StandardCharsets.ISO_8859_1);

                // 2. Find the last /ByteRange — the actual signature's range
                int brIdx = pdfLatin.lastIndexOf("/ByteRange");
                if (brIdx < 0) {
                    showVerifyResult(false, "Not a signed PDF\n(no /ByteRange found)");
                    return;
                }
                int lb = pdfLatin.indexOf('[', brIdx);
                int rb = pdfLatin.indexOf(']', lb);
                String[] parts = pdfLatin.substring(lb + 1, rb).trim().split("\\s+");
                int off1 = Integer.parseInt(parts[0].trim());
                int len1 = Integer.parseInt(parts[1].trim());
                int off2 = Integer.parseInt(parts[2].trim());
                int len2 = Integer.parseInt(parts[3].trim());

                // 3. Extract the PKCS#7 signature bytes from the /Contents region
                //    The excluded region [off1+len1 .. off2] contains: <hexhex...>
                String hexSig = pdfLatin.substring(off1 + len1 + 1, off2 - 1).trim();
                byte[] sigBytes = hexToBytes(hexSig);

                // 4. Build the signed content from the two byte ranges
                byte[] signedContent = new byte[len1 + len2];
                System.arraycopy(pdf, off1, signedContent, 0, len1);
                System.arraycopy(pdf, off2, signedContent, len1, len2);

                // 5. Load stored PC cert (saved by MyHostApduService after NFC auth)
                File certFile = new File(getFilesDir(), "pc_cert.der");
                if (!certFile.exists()) {
                    showVerifyResult(false, "PC certificate not found.\nPlease tap NFC with the PC first.");
                    return;
                }
                byte[] certDer = readFileBytes(certFile);
                X509Certificate pcCert = (X509Certificate) CertificateFactory
                        .getInstance("X.509")
                        .generateCertificate(new ByteArrayInputStream(certDer));

                // 6. Parse CMS / PKCS#7 and verify signature
                org.bouncycastle.jce.provider.BouncyCastleProvider bcProv =
                        new org.bouncycastle.jce.provider.BouncyCastleProvider();

                org.bouncycastle.cms.CMSSignedData cms = new org.bouncycastle.cms.CMSSignedData(
                        new org.bouncycastle.cms.CMSProcessableByteArray(signedContent),
                        sigBytes);

                org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder verifierBuilder =
                        new org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder()
                                .setProvider(bcProv);

                boolean verified = false;
                String signerName = "Unknown";

                for (org.bouncycastle.cms.SignerInformation signer :
                        cms.getSignerInfos().getSigners()) {
                    try {
                        if (signer.verify(verifierBuilder.build(pcCert))) {
                            verified = true;
                            String dn = pcCert.getSubjectDN().getName();
                            signerName = dn.contains("CN=")
                                    ? dn.substring(dn.indexOf("CN=") + 3).split(",")[0]
                                    : dn;
                        }
                    } catch (Exception ignored) { }
                }

                final boolean ok = verified;
                final String name = signerName;
                uiHandler.post(() -> showVerifyResult(ok, name));

            } catch (Exception e) {
                Log.e(TAG, "verifyPdfSignature error", e);
                uiHandler.post(() -> showVerifyResult(false, "Error: " + e.getMessage()));
            }
        }).start();
    }

    private void showVerifyResult(boolean valid, String signerOrError) {
        verifyResultText.setVisibility(View.VISIBLE);
        if (valid) {
            verifyResultText.setText("Signature Valid\nSigned by: " + signerOrError);
            verifyResultText.setTextColor(Color.parseColor("#2E7D32")); // dark green
            verifyResultText.setBackgroundColor(Color.parseColor("#E8F5E9")); // light green bg
        } else {
            verifyResultText.setText("Invalid / File Modified\n" + signerOrError);
            verifyResultText.setTextColor(Color.parseColor("#C62828")); // dark red
            verifyResultText.setBackgroundColor(Color.parseColor("#FFEBEE")); // light red bg
        }
    }

    /** Read all bytes from a content URI. */
    private byte[] readUriToBytes(Uri uri) throws IOException {
        try (InputStream is = getContentResolver().openInputStream(uri);
             ByteArrayOutputStream baos = new ByteArrayOutputStream()) {
            if (is == null) throw new IOException("Cannot open URI");
            byte[] buf = new byte[8192];
            int n;
            while ((n = is.read(buf)) != -1) baos.write(buf, 0, n);
            return baos.toByteArray();
        }
    }

    /** Read all bytes from a File. */
    private byte[] readFileBytes(File f) throws IOException {
        try (FileInputStream fis = new FileInputStream(f);
             ByteArrayOutputStream baos = new ByteArrayOutputStream()) {
            byte[] buf = new byte[4096];
            int n;
            while ((n = fis.read(buf)) != -1) baos.write(buf, 0, n);
            return baos.toByteArray();
        }
    }

    /** Decode a hex string to bytes (case-insensitive, ignores spaces/nulls). */
    private byte[] hexToBytes(String hex) {
        // Strip spaces and null chars that may pad the /Contents field
        StringBuilder sb = new StringBuilder();
        for (char c : hex.toCharArray()) {
            if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))
                sb.append(c);
        }
        String clean = sb.toString();
        int len = clean.length();
        byte[] out = new byte[len / 2];
        for (int i = 0; i < len; i += 2)
            out[i / 2] = (byte) Integer.parseInt(clean.substring(i, i + 2), 16);
        return out;
    }

    private void updateStatus(String status) {
        statusText.setText(status);
    }

    // -------------------------------------------------------------------------
    // mDNS / NSD Discovery
    // -------------------------------------------------------------------------

    private void startCaDiscoveryAndRegister(String deviceId) {
        nsdManager = (NsdManager) getSystemService(NsdManager.class);

        // Fallback timer: if no mDNS response within 8 s, use stored/default IP
        new Handler(Looper.getMainLooper()).postDelayed(() -> {
            if (!nsdDiscoveryFired) {
                String fallbackIp = getStoredCaHost();
                Log.w(TAG, "mDNS timeout — using stored/default CA host: " + fallbackIp);
                updateCaStatus("CA Status: Found at " + fallbackIp + " (fallback)");
                stopCaDiscovery();
                fireRegistration(deviceId, fallbackIp);
            }
        }, 8000);

        nsdDiscoveryListener = new NsdManager.DiscoveryListener() {
            @Override public void onDiscoveryStarted(String s) {
                Log.i(TAG, "NSD: discovery started");
            }
            @Override public void onStartDiscoveryFailed(String s, int err) {
                String fallbackIp = getStoredCaHost();
                Log.w(TAG, "NSD: start failed (err=" + err + ") — using fallback: " + fallbackIp);
                updateCaStatus("CA Status: Found at " + fallbackIp + " (fallback)");
                fireRegistration(deviceId, fallbackIp);
            }
            @Override public void onServiceFound(NsdServiceInfo info) {
                nsdManager.resolveService(info, new NsdManager.ResolveListener() {
                    @Override public void onResolveFailed(NsdServiceInfo i, int err) {
                        Log.w(TAG, "NSD: resolve failed err=" + err);
                    }
                    @Override public void onServiceResolved(NsdServiceInfo resolved) {
                        String ip = resolved.getHost().getHostAddress();
                        Log.i(TAG, "NSD: resolved CA server at " + ip);
                        uiHandler.post(() -> updateCaStatus("CA Status: Found at " + ip));
                        getSharedPreferences(PREFS_NAME, MODE_PRIVATE)
                                .edit().putString("ca_server_ip", ip).apply();
                        stopCaDiscovery();
                        fireRegistration(deviceId, ip);
                    }
                });
            }
            @Override public void onServiceLost(NsdServiceInfo info) {}
            @Override public void onDiscoveryStopped(String s) {}
            @Override public void onStopDiscoveryFailed(String s, int err) {}
        };

        nsdManager.discoverServices("_slds-ca._tcp", NsdManager.PROTOCOL_DNS_SD,
                nsdDiscoveryListener);
    }

    private void fireRegistration(String deviceId, String host) {
        synchronized (this) {
            if (nsdDiscoveryFired) return;
            nsdDiscoveryFired = true;
        }
        Log.i(TAG, "Starting CA registration via " + host);
        // Trigger registration immediately
        String finalHost = host;
        new Thread(() -> {
            AuthManager authManager = new AuthManager(this);
            boolean success = authManager.register(finalHost);

            if (success) {
                getSharedPreferences(PREFS_NAME, MODE_PRIVATE)
                        .edit().putString("ca_server_ip", finalHost).apply();
            }

            uiHandler.post(() -> {
                if (success) {
                    updateAuthStatus("Auth: Registered");
                    getSharedPreferences(PREFS_NAME, MODE_PRIVATE)
                            .edit().putBoolean(PREF_REGISTERED, true).apply();
                    Toast.makeText(MainActivity.this, "CA registration successful", Toast.LENGTH_SHORT).show();
                    Log.i(TAG, "CA registration successful");
                } else {
                    updateAuthStatus("Auth: Registration FAILED");
                    Toast.makeText(MainActivity.this, "CA registration failed. Check server is running.", Toast.LENGTH_LONG).show();
                    Log.e(TAG, "CA registration failed");
                }
            });
        }).start();
    }

    private void stopCaDiscovery() {
        if (nsdManager != null && nsdDiscoveryListener != null) {
            try { nsdManager.stopServiceDiscovery(nsdDiscoveryListener); } catch (Exception ignored) {}
            nsdDiscoveryListener = null;
        }
    }

    // -------------------------------------------------------------------------
    // CA Registration
    // -------------------------------------------------------------------------

    /** Returns the last successfully resolved CA host IP, or the compile-time fallback. */
    private String getStoredCaHost() {
        String stored = getSharedPreferences(PREFS_NAME, MODE_PRIVATE)
                .getString("ca_server_ip", null);
        return (stored != null) ? stored : CA_HOST_FALLBACK;
    }

    private void triggerCaRegistrationIfNeeded() {
        updateAuthStatus("Auth: Discovering CA server via mDNS...");
        updateCaStatus("CA Status: Searching...");
        Log.i(TAG, "Starting mDNS discovery and CA registration");

        // Always search for CA server on app startup (fresh discovery)
        String deviceId = "Android-" + android.os.Build.MODEL.replaceAll("\\s+", "-");
        startCaDiscoveryAndRegister(deviceId);
    }

    private void updateAuthStatus(String status) {
        if (authStatusText != null) {
            authStatusText.setText(status);
        }
    }

    private void updateCaStatus(String status) {
        if (caStatusText != null) {
            caStatusText.setText(status);
            // Green if found via mDNS, red if searching/fallback/error
            if ((status.contains("Found at") || status.contains("found at")) && !status.contains("fallback")) {
                caStatusText.setTextColor(getResources().getColor(android.R.color.holo_green_dark));
            } else {
                caStatusText.setTextColor(getResources().getColor(android.R.color.holo_red_light));
            }
        }
    }

    @Override
    public void onDestroy() {
        super.onDestroy();
        stopCaDiscovery();
    }
}