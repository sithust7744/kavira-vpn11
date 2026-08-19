package com.tester1.vpn.vpn;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.VpnService;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelFileDescriptor;

import com.tester1.vpn.MainActivity;
import com.tester1.vpn.OwnerSettingsStore;
import com.tester1.vpn.ProxyProfile;
import com.tester1.vpn.ProxyUriParser;
import com.tester1.vpn.R;
import com.tester1.vpn.SubscriptionClient;
import com.tester1.vpn.TextUtil;
import com.tester1.vpn.XrayConfigBuilder;

import java.io.IOException;
import java.util.List;

import go.Seq;
import libv2ray.CoreCallbackHandler;
import libv2ray.CoreController;
import libv2ray.Libv2ray;

public class TesterVpnService extends VpnService {
    public static final String ACTION_START = "com.tester1.vpn.START";
    public static final String ACTION_STOP = "com.tester1.vpn.STOP";
    public static final String ACTION_STATUS = "com.tester1.vpn.STATUS";
    public static final String EXTRA_RUNNING = "running";
    public static final String EXTRA_MESSAGE = "message";

    private static final String CHANNEL_ID = "tester1_vpn";
    private static final int NOTIFICATION_ID = 11;
    private static volatile boolean running;

    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private ParcelFileDescriptor vpnInterface;
    private CoreController coreController;
    private boolean stopping;

    public static boolean isRunning() {
        return running;
    }

    @Override
    public void onCreate() {
        super.onCreate();
        createNotificationChannel();
        try {
            OwnerSettingsStore.ensureDefaults(this);
            Seq.setContext(getApplicationContext());
            Libv2ray.initCoreEnv(getFilesDir().getAbsolutePath(), "");
            coreController = Libv2ray.newCoreController(new CoreCallbackHandler() {
                @Override
                public long startup() {
                    return 0;
                }

                @Override
                public long shutdown() {
                    if (!stopping) mainHandler.post(() -> stopInternal("Disconnected"));
                    return 0;
                }

                @Override
                public long onEmitStatus(long code, String status) {
                    // Keep core/server details out of the normal end-user UI.
                    return 0;
                }
            });
        } catch (Throwable t) {
            coreController = null;
        }
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent == null ? null : intent.getAction();
        if (ACTION_STOP.equals(action)) {
            stopInternal("Disconnected");
            return START_NOT_STICKY;
        }
        if (!ACTION_START.equals(action)) {
            stopSelf();
            return START_NOT_STICKY;
        }

        startForeground(NOTIFICATION_ID, makeNotification("Connecting…"));
        if (running) {
            broadcastStatus(true, "VPN connected.");
            return START_NOT_STICKY;
        }

        new Thread(this::startInternal, "Tester1-Xray-Start").start();
        return START_NOT_STICKY;
    }

    private void startInternal() {
        try {
            if (coreController == null) throw new IllegalStateException("VPN core unavailable.");

            String shareLink = resolveShareLink();
            ProxyProfile profile = ProxyUriParser.parse(shareLink);
            String xrayConfig = XrayConfigBuilder.build(profile);

            Builder builder = new Builder()
                    .setSession("Kavira VPN")
                    .setMtu(1500)
                    .addAddress("10.10.0.2", 30)
                    .addRoute("0.0.0.0", 0)
                    .addDnsServer("1.1.1.1")
                    .addDnsServer("8.8.8.8");

            try {
                builder.addDisallowedApplication(getPackageName());
            } catch (PackageManager.NameNotFoundException ignored) {
            }

            vpnInterface = builder.establish();
            if (vpnInterface == null) throw new IllegalStateException("Android could not establish VPN interface.");

            stopping = false;
            coreController.startLoop(xrayConfig, vpnInterface.getFd());
            running = true;
            updateNotification("Connected");
            broadcastStatus(true, "VPN connected.");
        } catch (Throwable t) {
            stopInternal("Connection failed.");
        }
    }

    private String resolveShareLink() throws Exception {
        String mode = OwnerSettingsStore.mode(this);
        if (OwnerSettingsStore.MODE_MANUAL.equals(mode)) {
            String manual = OwnerSettingsStore.manualConfig(this);
            if (TextUtil.isBlank(manual)) throw new IllegalStateException("Manual configuration unavailable.");
            ProxyUriParser.parse(manual);
            return manual.trim();
        }

        String subscriptionUrl = OwnerSettingsStore.subscriptionUrl(this);
        if (TextUtil.isBlank(subscriptionUrl)) throw new IllegalStateException("Subscription unavailable.");

        try {
            List<String> links = SubscriptionClient.fetchSupportedLinks(subscriptionUrl);
            String chosen = links.get(0);
            OwnerSettingsStore.saveCachedNode(this, chosen);
            return chosen;
        } catch (Exception fetchError) {
            String cached = OwnerSettingsStore.cachedNode(this);
            if (!TextUtil.isBlank(cached)) {
                ProxyUriParser.parse(cached);
                return cached;
            }
            throw fetchError;
        }
    }

    private synchronized void stopInternal(String message) {
        if (stopping) return;
        stopping = true;
        try {
            if (coreController != null) coreController.stopLoop();
        } catch (Throwable ignored) {
        }
        if (vpnInterface != null) {
            try {
                vpnInterface.close();
            } catch (IOException ignored) {
            }
            vpnInterface = null;
        }
        running = false;
        broadcastStatus(false, message);
        stopForeground(true);
        stopSelf();
        stopping = false;
    }

    @Override
    public void onRevoke() {
        stopInternal("VPN permission revoked");
        super.onRevoke();
    }

    @Override
    public void onDestroy() {
        if (running || vpnInterface != null) stopInternal("Disconnected");
        super.onDestroy();
    }

    private void broadcastStatus(boolean isRunning, String message) {
        Intent intent = new Intent(ACTION_STATUS);
        intent.setPackage(getPackageName());
        intent.putExtra(EXTRA_RUNNING, isRunning);
        intent.putExtra(EXTRA_MESSAGE, message);
        sendBroadcast(intent);
    }

    private void createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= 26) {
            NotificationChannel channel = new NotificationChannel(
                    CHANNEL_ID, "Kavira VPN", NotificationManager.IMPORTANCE_LOW);
            channel.setDescription("VPN connection status");
            getSystemService(NotificationManager.class).createNotificationChannel(channel);
        }
    }

    private Notification makeNotification(String text) {
        Intent open = new Intent(this, MainActivity.class);
        int flags = PendingIntent.FLAG_UPDATE_CURRENT;
        if (Build.VERSION.SDK_INT >= 23) flags |= PendingIntent.FLAG_IMMUTABLE;
        PendingIntent pending = PendingIntent.getActivity(this, 0, open, flags);
        Notification.Builder builder = Build.VERSION.SDK_INT >= 26
                ? new Notification.Builder(this, CHANNEL_ID)
                : new Notification.Builder(this);
        return builder
                .setSmallIcon(R.drawable.ic_vpn)
                .setContentTitle("Kavira VPN")
                .setContentText(text)
                .setContentIntent(pending)
                .setOngoing(true)
                .setCategory(Notification.CATEGORY_SERVICE)
                .build();
    }

    private void updateNotification(String text) {
        getSystemService(NotificationManager.class).notify(NOTIFICATION_ID, makeNotification(text));
    }
}
