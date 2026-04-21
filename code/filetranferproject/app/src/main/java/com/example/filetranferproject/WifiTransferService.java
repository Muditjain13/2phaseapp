package com.example.filetranferproject;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.os.Build;
import android.os.IBinder;
import android.util.Log;

import androidx.core.app.NotificationCompat;

public class WifiTransferService extends Service {
    private static final String TAG = "WifiTransferService";
    private static final String NOTIFICATION_CHANNEL_ID = "WifiTransferChannel";
    private static final int NOTIFICATION_ID = 2001;

    private static TcpTransferCallback tcpCallback;
    private TcpTransferThread tcpThread;

    public static void setTcpCallback(TcpTransferCallback callback) {
        tcpCallback = callback;
    }

    @Override
    public void onCreate() {
        super.onCreate();
        Log.i(TAG, "[SERVICE-LIFECYCLE] ===== onCreate CALLED =====");
        Log.i(TAG, "[SERVICE-LIFECYCLE] Process ID: " + android.os.Process.myPid());
        Log.i(TAG, "[SERVICE-LIFECYCLE] Creating notification channel...");
        createNotificationChannel();
        Log.i(TAG, "[SERVICE-LIFECYCLE] Starting foreground service...");
        startForeground(NOTIFICATION_ID, createNotification());
        Log.i(TAG, "[SERVICE-LIFECYCLE] WifiTransferService created and running as foreground service");
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        Log.i(TAG, "[SERVICE-LIFECYCLE] ===== onStartCommand CALLED =====");
        Log.i(TAG, "[SERVICE-LIFECYCLE] intent=" + (intent != null ? intent : "null"));
        Log.i(TAG, "[SERVICE-LIFECYCLE] flags=" + flags + ", startId=" + startId);

        if (tcpCallback == null) {
            Log.e(TAG, "[SERVICE-LIFECYCLE] ERROR: tcpCallback not set!");
            Log.e(TAG, "[SERVICE-LIFECYCLE] tcpCallback is null, returning START_NOT_STICKY");
            return START_NOT_STICKY;
        }
        Log.i(TAG, "[SERVICE-LIFECYCLE] tcpCallback is set");

        if (tcpThread == null) {
            Log.i(TAG, "[SERVICE-LIFECYCLE] tcpThread is null, creating new thread...");
            tcpThread = new TcpTransferThread(tcpCallback);
            tcpThread.setName("TCP-Transfer-Thread-" + System.currentTimeMillis());
            Log.i(TAG, "[SERVICE-LIFECYCLE] TcpTransferThread created: " + tcpThread.getName());
        } else {
            Log.i(TAG, "[SERVICE-LIFECYCLE] tcpThread exists, isAlive=" + tcpThread.isAlive());
        }

        if (!tcpThread.isAlive()) {
            Log.i(TAG, "[SERVICE-LIFECYCLE] Thread not alive, starting it...");
            tcpThread.start();
            Log.i(TAG, "[SERVICE-LIFECYCLE] TCP transfer thread started successfully");
            Log.i(TAG, "[SERVICE-LIFECYCLE] Thread state: isAlive=" + tcpThread.isAlive());
        } else {
            Log.i(TAG, "[SERVICE-LIFECYCLE] Thread already alive, not starting again");
        }

        Log.i(TAG, "[SERVICE-LIFECYCLE] onStartCommand returning START_STICKY");
        return START_STICKY;
    }

    @Override
    public void onDestroy() {
        super.onDestroy();
        Log.i(TAG, "[SERVICE-LIFECYCLE] ===== onDestroy CALLED =====");
        Log.i(TAG, "[SERVICE-LIFECYCLE] Destroying WifiTransferService...");
        if (tcpThread != null) {
            Log.i(TAG, "[SERVICE-LIFECYCLE] tcpThread exists, isAlive=" + tcpThread.isAlive());
            Log.i(TAG, "[SERVICE-LIFECYCLE] Interrupting tcpThread...");
            tcpThread.interrupt();
            Log.i(TAG, "[SERVICE-LIFECYCLE] Waiting for tcpThread to die (timeout 5000ms)...");
            try {
                tcpThread.join(5000);
                Log.i(TAG, "[SERVICE-LIFECYCLE] tcpThread joined successfully");
            } catch (InterruptedException e) {
                Log.e(TAG, "[SERVICE-LIFECYCLE] Error waiting for thread: " + e.getMessage());
            }
            Log.i(TAG, "[SERVICE-LIFECYCLE] After join: isAlive=" + tcpThread.isAlive());
        } else {
            Log.i(TAG, "[SERVICE-LIFECYCLE] tcpThread is null");
        }
        Log.i(TAG, "[SERVICE-LIFECYCLE] WifiTransferService destroyed");
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    private void createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationChannel channel = new NotificationChannel(
                    NOTIFICATION_CHANNEL_ID,
                    "Wi-Fi File Transfer",
                    NotificationManager.IMPORTANCE_LOW);
            channel.setDescription("File transfer over Wi-Fi Direct");
            NotificationManager manager = getSystemService(NotificationManager.class);
            if (manager != null) {
                manager.createNotificationChannel(channel);
            }
        }
    }

    private Notification createNotification() {
        return new NotificationCompat.Builder(this, NOTIFICATION_CHANNEL_ID)
                .setContentTitle("Secure File Transfer")
                .setContentText("Wi-Fi transfer in progress...")
                .setSmallIcon(android.R.drawable.ic_dialog_info)
                .setPriority(NotificationCompat.PRIORITY_LOW)
                .build();
    }
}
