package com.example.filetranferproject;

import android.util.Log;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.ServerSocket;
import java.net.Socket;

public class TcpTransferThread extends Thread {
    private static final String TAG = "TcpTransferThread";
    private static final int TCP_PORT = 8765;

    private ServerSocket serverSocket;
    private volatile boolean shouldStop = false;
    private TcpTransferCallback callback;
    private volatile boolean phase1Complete = false;  // Flag: phase 1 (FILE_PAYLOAD) done, waiting for phase 2

    public TcpTransferThread(TcpTransferCallback callback) {
        this.callback = callback;
        setName("TCP-Transfer-Thread");
    }

    @Override
    public void run() {
        Log.i(TAG, "[TCP-THREAD] ===== TCP SERVER THREAD STARTING =====");
        Log.i(TAG, "[TCP-THREAD] Thread ID: " + Thread.currentThread().getId() + ", Name: " + Thread.currentThread().getName());
        Log.i(TAG, "[TCP-THREAD] Starting TCP server on port " + TCP_PORT);
        phase1Complete = false;  // Reset flag for fresh start
        Log.i(TAG, "[TCP-THREAD] phase1Complete reset to false");
        try {
            serverSocket = new ServerSocket(TCP_PORT);
            serverSocket.setReuseAddress(true);
            Log.i(TAG, "[TCP-THREAD] Server socket created successfully");
            Log.i(TAG, "[TCP-THREAD] Listening on port " + TCP_PORT);
            Log.i(TAG, "[TCP-THREAD] Socket options: ReuseAddress=true");
            Log.i(TAG, "[TCP-THREAD] Server socket state: isBound=" + serverSocket.isBound() + ", isClosed=" + serverSocket.isClosed());

            while (!shouldStop && !Thread.currentThread().isInterrupted()) {
                try {
                    Log.i(TAG, "[TCP-THREAD] ===== WAITING FOR CLIENT CONNECTION =====");
                    Log.i(TAG, "[TCP-THREAD] shouldStop=" + shouldStop + ", isInterrupted=" + Thread.currentThread().isInterrupted());
                    Socket clientSocket = serverSocket.accept();
                    Log.i(TAG, "[TCP-THREAD] ===== CLIENT ACCEPTED =====");
                    Log.i(TAG, "[TCP-THREAD] Client connected from " + clientSocket.getInetAddress() + ":" + clientSocket.getPort());
                    Log.i(TAG, "[TCP-THREAD] Local address: " + clientSocket.getLocalAddress() + ":" + clientSocket.getLocalPort());
                    Log.i(TAG, "[TCP-THREAD] Socket state: isBound=" + clientSocket.isBound() + ", isClosed=" + clientSocket.isClosed());

                    Thread clientThread = new Thread(() -> handleClient(clientSocket));
                    clientThread.start();

                } catch (IOException e) {
                    if (!shouldStop) {
                        Log.e(TAG, "[TCP-THREAD] Error accepting connection: " + e.getMessage());
                        Log.e(TAG, "[TCP-THREAD] Full exception: " + android.util.Log.getStackTraceString(e));
                    } else {
                        Log.i(TAG, "[TCP-THREAD] IOException during accept (shouldStop=true, expected): " + e.getMessage());
                    }
                }
            }
            Log.i(TAG, "[TCP-THREAD] Main accept loop exited (shouldStop=" + shouldStop + ")");
        } catch (IOException e) {
            Log.e(TAG, "[TCP-THREAD] Failed to create server socket: " + e.getMessage());
            Log.e(TAG, "[TCP-THREAD] Full exception: " + android.util.Log.getStackTraceString(e));
        } finally {
            Log.i(TAG, "[TCP-THREAD] Calling cleanup...");
            cleanup();
            Log.i(TAG, "[TCP-THREAD] TCP thread completely stopped");
        }
    }

    private void handleClient(Socket socket) {
        long startTime = System.currentTimeMillis();
        Log.i(TAG, "[HANDLECLIENT] ===== HANDLECLIENT START =====");
        Log.i(TAG, "[HANDLECLIENT] Thread: " + Thread.currentThread().getName() + " ID=" + Thread.currentThread().getId());
        try {
            callback.log(TAG, "[TCP-START] Client connected from " + socket.getInetAddress().getHostAddress() + ":" + socket.getPort());
            callback.log(TAG, "[TCP-START] Local address: " + socket.getLocalAddress().getHostAddress() + ":" + socket.getLocalPort());
            Log.i(TAG, "[HANDLECLIENT] Socket created: isClosed=" + socket.isClosed() + ", isBound=" + socket.isBound() + ", isConnected=" + socket.isConnected());

            Log.i(TAG, "[HANDLECLIENT] Setting socket options...");
            socket.setTcpNoDelay(true);
            Log.i(TAG, "[HANDLECLIENT] TcpNoDelay set to true");
            socket.setSoTimeout(30000);
            Log.i(TAG, "[HANDLECLIENT] SoTimeout set to 30000ms");
            callback.log(TAG, "[TCP-START] Socket options: TcpNoDelay=true, SoTimeout=30000ms");

            // Check if transfer mode is RECEIVE (skip Phase 1, go straight to Phase 2)
            if (MyHostApduService.transferMode == MyHostApduService.TransferMode.RECEIVE) {
                callback.log(TAG, "[RECEIVE-MODE] Phone in RECEIVE mode - skipping Phase 1, waiting for file from PC");
                Log.i(TAG, "[HANDLECLIENT] transferMode=RECEIVE, routing to handlePhase2");
                handlePhase2(socket);
                Log.i(TAG, "[HANDLECLIENT] handlePhase2 completed, returning");
                return;
            }

            // Check if this is Phase 2 connection (file selection + signing done on PC side)
            Log.i(TAG, "[HANDLECLIENT] Checking phase1Complete flag: " + phase1Complete);
            if (phase1Complete) {
                callback.log(TAG, "[PHASE-2] New connection detected - Phase 1 complete, skipping FILE_PAYLOAD, waiting for SIGNED_PAYLOAD");
                Log.i(TAG, "[HANDLECLIENT] phase1Complete=true, routing to handlePhase2");
                handlePhase2(socket);
                Log.i(TAG, "[HANDLECLIENT] handlePhase2 completed, returning");
                return;
            }
            Log.i(TAG, "[HANDLECLIENT] phase1Complete=false, continuing with Phase 1");

            InputStream in = socket.getInputStream();
            OutputStream out = socket.getOutputStream();

            callback.log(TAG, "[TCP-1] Waiting for REQUEST_FILE (0x01)...");
            int opcode = in.read();
            callback.log(TAG, "[TCP-1] Received opcode: 0x" + Integer.toHexString(opcode) + " (expect 0x01)");
            if (opcode != 0x01) {
                callback.log(TAG, "[TCP-1-ERROR] Expected REQUEST_FILE (0x01), got 0x" + Integer.toHexString(opcode));
                return;
            }
            callback.log(TAG, "[TCP-1] REQUEST_FILE received successfully");

            callback.log(TAG, "[TCP-2] Loading file to send...");
            File fileToSend = new File(callback.getFilesDir(), "file_to_send.bin");
            File metadataFile = new File(callback.getFilesDir(), "file_metadata.txt");

            if (!fileToSend.exists()) {
                callback.log(TAG, "[TCP-2-ERROR] file_to_send.bin not found at: " + fileToSend.getAbsolutePath());
                return;
            }
            callback.log(TAG, "[TCP-2] File found: " + fileToSend.getAbsolutePath() + " (size=" + fileToSend.length() + " bytes)");

            callback.log(TAG, "[TCP-2a] Reading file data into memory...");
            byte[] data = new byte[(int) fileToSend.length()];
            try (FileInputStream fis = new FileInputStream(fileToSend)) {
                int total = 0;
                while (total < data.length) {
                    int n = fis.read(data, total, data.length - total);
                    if (n == -1) break;
                    total += n;
                }
                callback.log(TAG, "[TCP-2a] Read " + total + " bytes from file");
            }

            String baseName = "file";
            String ext = ".bin";
            if (metadataFile.exists()) {
                callback.log(TAG, "[TCP-2b] Reading metadata file...");
                byte[] mb = new byte[(int) metadataFile.length()];
                try (FileInputStream fis = new FileInputStream(metadataFile)) { fis.read(mb); }
                String[] parts = new String(mb, "UTF-8").split("\n");
                if (parts.length >= 2) { baseName = parts[0]; ext = parts[1]; }
                callback.log(TAG, "[TCP-2b] Metadata: baseName=" + baseName + ", ext=" + ext);
            } else {
                callback.log(TAG, "[TCP-2b] No metadata file found, using defaults");
            }
            String fullName = baseName + ext;
            byte[] nameBytes = fullName.getBytes("UTF-8");
            callback.log(TAG, "[TCP-2c] Full filename: " + fullName + " (nameLen=" + nameBytes.length + ")");

            callback.log(TAG, "[TCP-2d] Computing MD5...");
            byte[] md5 = callback.calculateMD5(data, data.length);
            callback.log(TAG, "[TCP-2d] MD5 computed: " + callback.bytesToHex(md5));

            callback.log(TAG, "[TCP-3] Preparing FILE_PAYLOAD header...");
            int fileSize = data.length;
            byte[] header = new byte[4 + 2 + nameBytes.length + 16];
            header[0] = (byte)((fileSize >> 24) & 0xFF);
            header[1] = (byte)((fileSize >> 16) & 0xFF);
            header[2] = (byte)((fileSize >>  8) & 0xFF);
            header[3] = (byte)( fileSize         & 0xFF);
            header[4] = (byte)((nameBytes.length >> 8) & 0xFF);
            header[5] = (byte)( nameBytes.length        & 0xFF);
            System.arraycopy(nameBytes, 0, header, 6, nameBytes.length);
            System.arraycopy(md5, 0, header, 6 + nameBytes.length, 16);
            callback.log(TAG, "[TCP-3] Header size: " + header.length + " bytes");

            callback.log(TAG, "[TCP-3a] Sending FILE_PAYLOAD header...");
            out.write(header);
            callback.log(TAG, "[TCP-3a] Header sent");

            callback.log(TAG, "[TCP-3b] Sending FILE_PAYLOAD data (" + fileSize + " bytes)...");
            out.write(data);
            callback.log(TAG, "[TCP-3b] Data sent");

            callback.log(TAG, "[TCP-3c] Flushing output stream...");
            out.flush();
            callback.log(TAG, "[TCP-3] FILE_PAYLOAD sent (" + fileSize + " bytes, name=" + fullName + ")");

            // ===== PHASE 1 COMPLETE =====
            // FILE_PAYLOAD transfer is complete. Close connection and wait for Phase 2 reconnection.
            // PC will sign the file and reconnect for SIGNED_PAYLOAD transfer via a new WiFi Direct group.
            long phase1ElapsedTime = System.currentTimeMillis() - startTime;
            Log.i(TAG, "[PHASE1-COMPLETE] FILE_PAYLOAD sent successfully in " + phase1ElapsedTime + "ms");
            callback.log(TAG, "[PHASE-1-COMPLETE] FILE_PAYLOAD sent successfully. Closing connection.");
            callback.log(TAG, "[PHASE-1-COMPLETE] PC will sign file and reconnect for Phase 2 via new WiFi Direct group.");

            // Set flag so next connection knows we're in phase 2
            Log.i(TAG, "[PHASE1-COMPLETE] Setting phase1Complete=true");
            phase1Complete = true;
            Log.i(TAG, "[PHASE1-COMPLETE] phase1Complete flag is now: " + phase1Complete);

            // Close the socket gracefully to signal PC that Phase 1 is complete
            if (socket != null) {
                Log.i(TAG, "[PHASE1-COMPLETE] Socket exists, isClosed=" + socket.isClosed());
                if (!socket.isClosed()) {
                    Log.i(TAG, "[PHASE1-COMPLETE] Closing socket...");
                    socket.close();
                    Log.i(TAG, "[PHASE1-COMPLETE] Socket closed successfully");
                    callback.log(TAG, "[PHASE-1-COMPLETE] Socket closed. Server will wait for Phase 2 connection.");
                }
            } else {
                Log.i(TAG, "[PHASE1-COMPLETE] Socket is null - cannot close");
            }

            // Exit handleClient - server will loop back and accept Phase 2 connection
            Log.i(TAG, "[PHASE1-COMPLETE] Exiting handleClient, server will loop back to accept()");
            return;

        } catch (Exception e) {
            long totalTime = System.currentTimeMillis() - startTime;
            Log.e(TAG, "[TCP-ERROR] Exception at " + totalTime + "ms");
            callback.log(TAG, "[TCP-ERROR] Exception at " + totalTime + "ms: " + e.getClass().getSimpleName() + " - " + e.getMessage());
            callback.log(TAG, "[TCP-ERROR] Root cause: " + (e.getCause() != null ? e.getCause().toString() : "none"));
            callback.log(TAG, "[TCP-ERROR-STACKTRACE]");
            for (StackTraceElement ste : e.getStackTrace()) {
                callback.log(TAG, "[TCP-ERROR-STACK] at " + ste.toString());
            }
            Log.e(TAG, "[TCP-ERROR] Full exception: " + android.util.Log.getStackTraceString(e));
        } finally {
            // Don't reset phase1Complete here - it needs to persist for Phase 2 connection
            // It will be reset after Phase 2 completes, or when a new full cycle starts
            long totalTime = System.currentTimeMillis() - startTime;
            Log.i(TAG, "[HANDLECLIENT-FINALLY] ===== HANDLECLIENT ENDING =====");
            Log.i(TAG, "[HANDLECLIENT-FINALLY] Total time in handleClient: " + totalTime + "ms");
            callback.log(TAG, "[TCP-FINALLY] handleClient ending after " + totalTime + "ms");
            try {
                if (socket != null) {
                    Log.i(TAG, "[HANDLECLIENT-FINALLY] Socket state: isClosed=" + socket.isClosed() + ", isBound=" + socket.isBound());
                    if (!socket.isClosed()) {
                        callback.log(TAG, "[TCP-FINALLY] Socket still open, closing...");
                        Log.i(TAG, "[HANDLECLIENT-FINALLY] Closing socket...");
                        socket.close();
                        Log.i(TAG, "[HANDLECLIENT-FINALLY] Socket closed successfully");
                    }
                }
            } catch (Exception ex) {
                callback.log(TAG, "[TCP-FINALLY-ERROR] Failed to close socket: " + ex.getMessage());
                Log.e(TAG, "[HANDLECLIENT-FINALLY-ERROR] Socket close error: " + ex.getMessage());
            }
            Log.i(TAG, "[HANDLECLIENT-FINALLY] Thread " + Thread.currentThread().getName() + " exiting");
        }
    }

    private void handlePhase2(Socket socket) {
        long startTime = System.currentTimeMillis();
        Log.i(TAG, "[PHASE2-HANDLER] ===== PHASE 2 HANDLER START =====");
        Log.i(TAG, "[PHASE2-HANDLER] Thread: " + Thread.currentThread().getName() + " ID=" + Thread.currentThread().getId());
        Log.i(TAG, "[PHASE2-HANDLER] Socket: isClosed=" + socket.isClosed() + ", isConnected=" + socket.isConnected());
        try {
            Log.i(TAG, "[PHASE2-HANDLER] Getting input/output streams...");
            InputStream in = socket.getInputStream();
            OutputStream out = socket.getOutputStream();
            Log.i(TAG, "[PHASE2-HANDLER] Streams obtained successfully");

            callback.log(TAG, "[PHASE-2] Waiting for SIGNED_PAYLOAD (0x04) from PC...");
            Log.i(TAG, "[PHASE2-HANDLER] About to read first opcode byte...");
            long preSignedPayloadTime = System.currentTimeMillis();
            int sigOpcode;

            // Similar keep-alive handling as Phase 1, but no FILE_PAYLOAD transmission
            int opcodeReadAttempt = 0;
            while (true) {
                opcodeReadAttempt++;
                Log.i(TAG, "[PHASE2-HANDLER] Opcode read attempt #" + opcodeReadAttempt);
                sigOpcode = in.read();
                long postSignedPayloadTime = System.currentTimeMillis();
                long waitTime = postSignedPayloadTime - preSignedPayloadTime;
                Log.i(TAG, "[PHASE2-HANDLER] Read opcode: 0x" + Integer.toHexString(sigOpcode) + " after " + waitTime + "ms");
                callback.log(TAG, "[PHASE-2-4] Received opcode: 0x" + Integer.toHexString(sigOpcode) + " after " + waitTime + "ms");

                if (sigOpcode == 0x03) {
                    Log.i(TAG, "[PHASE2-HANDLER] Opcode 0x03 (KEEP_ALIVE) received, continuing wait...");
                    callback.log(TAG, "[PHASE-2-KEEPALIVE] Received keep-alive from PC, continuing to wait for SIGNED_PAYLOAD...");
                    continue;
                }

                if (sigOpcode == 0x04) {
                    Log.i(TAG, "[PHASE2-HANDLER] Opcode 0x04 (SIGNED_PAYLOAD) received - CORRECT!");
                    callback.log(TAG, "[PHASE-2-4] SIGNED_PAYLOAD opcode received (0x04)");
                    break;
                }

                Log.e(TAG, "[PHASE2-HANDLER] Unexpected opcode: 0x" + Integer.toHexString(sigOpcode) + ", expected 0x04");
                callback.log(TAG, "[PHASE-2-ERROR] Expected SIGNED_PAYLOAD (0x04), got 0x" + Integer.toHexString(sigOpcode));
                return;
            }

            // Read SIGNED_PAYLOAD: [size:4][nameLen:2][name][data...]
            callback.log(TAG, "[PHASE-2-4a] Reading signed payload size (4 bytes)...");
            byte[] sizeBytes = new byte[4];
            callback.readFully(in, sizeBytes);
            int signedSize = ((sizeBytes[0] & 0xFF) << 24) | ((sizeBytes[1] & 0xFF) << 16)
                           | ((sizeBytes[2] & 0xFF) <<  8) |  (sizeBytes[3] & 0xFF);
            callback.log(TAG, "[PHASE-2-4a] Signed payload size: " + signedSize + " bytes");

            callback.log(TAG, "[PHASE-2-4b] Reading signed name length (2 bytes)...");
            byte[] nameLenBytes = new byte[2];
            callback.readFully(in, nameLenBytes);
            int signedNameLen = ((nameLenBytes[0] & 0xFF) << 8) | (nameLenBytes[1] & 0xFF);
            callback.log(TAG, "[PHASE-2-4b] Signed name length: " + signedNameLen + " bytes");

            callback.log(TAG, "[PHASE-2-4c] Reading signed filename (" + signedNameLen + " bytes)...");
            byte[] signedNameBytes = new byte[signedNameLen];
            callback.readFully(in, signedNameBytes);
            String signedName = new String(signedNameBytes, "UTF-8");
            callback.log(TAG, "[PHASE-2-4c] Signed filename: " + signedName);

            callback.log(TAG, "[PHASE-2-4d] Reading signed data (" + signedSize + " bytes)...");

            // Adjust socket timeout based on file size (assume 1 Mbps minimum over WiFi Direct)
            long estimatedSeconds = (signedSize / (1024 * 1024)) + 30;  // +30s buffer
            int dynamicTimeoutMs = (int) Math.max(60000, estimatedSeconds * 1000);
            socket.setSoTimeout(dynamicTimeoutMs);
            Log.i(TAG, "[PHASE-2] Dynamic timeout set: " + dynamicTimeoutMs + "ms for " + signedSize + " bytes");

            callback.log(TAG, "[PHASE-2-5] Saving signed file...");
            long preDataRead = System.currentTimeMillis();
            int chunkSize = 1024 * 1024; // 1MB chunks
            byte[] chunk = new byte[chunkSize];
            long totalRead = 0;
            byte[] fileData = new byte[signedSize];
            File savedFile = null;

            try {
                while (totalRead < signedSize) {
                    int toRead = (int) Math.min(chunkSize, signedSize - totalRead);
                    callback.readFully(in, chunk, 0, toRead);
                    System.arraycopy(chunk, 0, fileData, (int) totalRead, toRead);
                    totalRead += toRead;
                    if (totalRead % (10 * 1024 * 1024) == 0) {
                        callback.log(TAG, "[PHASE-2-4d] Progress: " + (totalRead / (1024 * 1024)) + " MB / " + (signedSize / (1024 * 1024)) + " MB");
                    }
                }
                long postDataRead = System.currentTimeMillis();
                callback.log(TAG, "[PHASE-2-4d] Signed data received (" + signedSize + " bytes) in " + (postDataRead - preDataRead) + "ms");

                savedFile = callback.saveFileToAppropriateLocation(signedName, fileData, signedSize);
                if (savedFile != null) {
                    callback.log(TAG, "[PHASE-2-5] File saved to: " + savedFile.getAbsolutePath());
                } else {
                    callback.log(TAG, "[PHASE-2-5-ERROR] saveFileToAppropriateLocation returned null");
                    throw new IOException("Failed to save file: saveFileToAppropriateLocation returned null");
                }
            } catch (Exception e) {
                callback.log(TAG, "[PHASE-2-5-ERROR] Failed to save file: " + e.getMessage());
                throw e;
            }

            callback.log(TAG, "[PHASE-2-6] Sending ACK (0x06)...");
            out.write(0x06);
            out.flush();
            callback.log(TAG, "[PHASE-2-6] ACK sent — Phase 2 complete");

            long totalTime = System.currentTimeMillis() - startTime;
            callback.log(TAG, "[PHASE-2-COMPLETE] Phase 2 transfer completed successfully in " + totalTime + "ms");
            callback.updateNotification("Transfer complete: " + signedName);
            callback.showToast("File received: " + signedName);

            // Reset phase1Complete flag after full cycle completes (Phase 1 + Phase 2)
            Log.i(TAG, "[PHASE-2-COMPLETE] Resetting phase1Complete for next full cycle");
            phase1Complete = false;

        } catch (Exception e) {
            long totalTime = System.currentTimeMillis() - startTime;
            callback.log(TAG, "[PHASE-2-ERROR] Exception at " + totalTime + "ms: " + e.getClass().getSimpleName() + " - " + e.getMessage());
        } finally {
            try {
                if (socket != null && !socket.isClosed()) {
                    socket.close();
                }
            } catch (Exception ex) {
                callback.log(TAG, "[PHASE-2-FINALLY-ERROR] Failed to close socket: " + ex.getMessage());
            }
        }
    }

    private void handlePhase2_SameSocket(Socket socket, InputStream in, OutputStream out) {
        long startTime = System.currentTimeMillis();
        Log.i(TAG, "[PHASE2-SAME-SOCKET] ===== PHASE 2 (SAME SOCKET) START =====");
        try {
            callback.log(TAG, "[PHASE-2-SAME-SOCKET] Processing SIGNED_PAYLOAD on same socket...");

            // Read SIGNED_PAYLOAD: [opcode already read] [size:4][nameLen:2][name][data...]
            callback.log(TAG, "[PHASE-2-4a] Reading signed payload size (4 bytes)...");
            byte[] sizeBytes = new byte[4];
            callback.readFully(in, sizeBytes);
            int signedSize = ((sizeBytes[0] & 0xFF) << 24) | ((sizeBytes[1] & 0xFF) << 16)
                           | ((sizeBytes[2] & 0xFF) <<  8) |  (sizeBytes[3] & 0xFF);
            callback.log(TAG, "[PHASE-2-4a] Signed payload size: " + signedSize + " bytes");

            callback.log(TAG, "[PHASE-2-4b] Reading signed name length (2 bytes)...");
            byte[] nameLenBytes = new byte[2];
            callback.readFully(in, nameLenBytes);
            int signedNameLen = ((nameLenBytes[0] & 0xFF) << 8) | (nameLenBytes[1] & 0xFF);
            callback.log(TAG, "[PHASE-2-4b] Signed name length: " + signedNameLen + " bytes");

            callback.log(TAG, "[PHASE-2-4c] Reading signed filename (" + signedNameLen + " bytes)...");
            byte[] signedNameBytes = new byte[signedNameLen];
            callback.readFully(in, signedNameBytes);
            String signedName = new String(signedNameBytes, "UTF-8");
            callback.log(TAG, "[PHASE-2-4c] Signed filename: " + signedName);

            callback.log(TAG, "[PHASE-2-4d] Reading signed data (" + signedSize + " bytes)...");

            // Adjust socket timeout based on file size (assume 1 Mbps minimum over WiFi Direct)
            long estimatedSeconds = (signedSize / (1024 * 1024)) + 30;  // +30s buffer
            int dynamicTimeoutMs = (int) Math.max(60000, estimatedSeconds * 1000);
            socket.setSoTimeout(dynamicTimeoutMs);
            Log.i(TAG, "[PHASE-2-SAME-SOCKET] Dynamic timeout set: " + dynamicTimeoutMs + "ms for " + signedSize + " bytes");

            callback.log(TAG, "[PHASE-2-5] Saving signed file...");
            long preDataRead = System.currentTimeMillis();
            int chunkSize = 1024 * 1024; // 1MB chunks
            byte[] chunk = new byte[chunkSize];
            long totalRead = 0;
            byte[] fileData = new byte[signedSize];
            File savedFile = null;

            try {
                while (totalRead < signedSize) {
                    int toRead = (int) Math.min(chunkSize, signedSize - totalRead);
                    callback.readFully(in, chunk, 0, toRead);
                    System.arraycopy(chunk, 0, fileData, (int) totalRead, toRead);
                    totalRead += toRead;
                    if (totalRead % (10 * 1024 * 1024) == 0) {
                        callback.log(TAG, "[PHASE-2-4d] Progress: " + (totalRead / (1024 * 1024)) + " MB / " + (signedSize / (1024 * 1024)) + " MB");
                    }
                }
                long postDataRead = System.currentTimeMillis();
                callback.log(TAG, "[PHASE-2-4d] Signed data received (" + signedSize + " bytes) in " + (postDataRead - preDataRead) + "ms");

                savedFile = callback.saveFileToAppropriateLocation(signedName, fileData, signedSize);
                if (savedFile != null) {
                    callback.log(TAG, "[PHASE-2-5] File saved to: " + savedFile.getAbsolutePath());
                } else {
                    callback.log(TAG, "[PHASE-2-5-ERROR] saveFileToAppropriateLocation returned null");
                    throw new IOException("Failed to save file: saveFileToAppropriateLocation returned null");
                }
            } catch (Exception e) {
                callback.log(TAG, "[PHASE-2-5-ERROR] Failed to save file: " + e.getMessage());
                throw e;
            }

            callback.log(TAG, "[PHASE-2-6] Sending ACK (0x06)...");
            out.write(0x06);
            out.flush();
            callback.log(TAG, "[PHASE-2-6] ACK sent — Phase 2 complete");

            long totalTime = System.currentTimeMillis() - startTime;
            callback.log(TAG, "[PHASE-2-SAME-SOCKET-COMPLETE] Phase 2 (same socket) completed in " + totalTime + "ms");
            callback.updateNotification("Transfer complete: " + signedName);
            callback.showToast("File received: " + signedName);

        } catch (Exception e) {
            long totalTime = System.currentTimeMillis() - startTime;
            callback.log(TAG, "[PHASE-2-SAME-SOCKET-ERROR] Exception at " + totalTime + "ms: " + e.getClass().getSimpleName() + " - " + e.getMessage());
            Log.e(TAG, "[PHASE2-SAME-SOCKET-ERROR] " + android.util.Log.getStackTraceString(e));
        }
    }

    public void stopServer() {
        Log.i(TAG, "[STOPSERVER] ===== STOP SERVER CALLED =====");
        Log.i(TAG, "[STOPSERVER] Setting shouldStop=true");
        shouldStop = true;
        if (serverSocket != null) {
            Log.i(TAG, "[STOPSERVER] ServerSocket exists, isClosed=" + serverSocket.isClosed());
            if (!serverSocket.isClosed()) {
                try {
                    Log.i(TAG, "[STOPSERVER] Closing server socket...");
                    serverSocket.close();
                    Log.i(TAG, "[STOPSERVER] Server socket closed successfully");
                } catch (IOException e) {
                    Log.e(TAG, "[STOPSERVER] Error closing server socket: " + e.getMessage());
                }
            }
        } else {
            Log.i(TAG, "[STOPSERVER] ServerSocket is null");
        }
        Log.i(TAG, "[STOPSERVER] Calling interrupt()");
        interrupt();
        Log.i(TAG, "[STOPSERVER] stopServer completed");
    }

    private void cleanup() {
        Log.i(TAG, "[CLEANUP] ===== CLEANUP START =====");
        Log.i(TAG, "[CLEANUP] Cleaning up resources");
        Log.i(TAG, "[CLEANUP] Thread: " + Thread.currentThread().getName() + " ID=" + Thread.currentThread().getId());
        try {
            if (serverSocket != null) {
                Log.i(TAG, "[CLEANUP] ServerSocket exists, isClosed=" + serverSocket.isClosed());
                if (!serverSocket.isClosed()) {
                    Log.i(TAG, "[CLEANUP] Closing server socket...");
                    serverSocket.close();
                    Log.i(TAG, "[CLEANUP] Server socket closed");
                }
            } else {
                Log.i(TAG, "[CLEANUP] ServerSocket is null");
            }
        } catch (IOException e) {
            Log.e(TAG, "[CLEANUP] Error during cleanup: " + e.getMessage());
        }
        Log.i(TAG, "[CLEANUP] TCP server stopped");
    }
}
