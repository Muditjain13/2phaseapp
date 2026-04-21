package com.example.filetranferproject;

import java.io.File;
import java.io.InputStream;

/**
 * Callback interface for TCP transfer operations.
 * Allows TcpTransferThread to access MyHostApduService methods without tight coupling.
 */
public interface TcpTransferCallback {
    File getFilesDir();
    File saveFileToAppropriateLocation(String filename, byte[] data, int dataLength);
    void readFully(InputStream in, byte[] buf) throws java.io.IOException;
    void readFully(InputStream in, byte[] buf, int offset, int len) throws java.io.IOException;
    byte[] calculateMD5(byte[] data, int length);
    String bytesToHex(byte[] bytes);
    void updateNotification(String message);
    void log(String tag, String message);
    void showToast(String message);
}
