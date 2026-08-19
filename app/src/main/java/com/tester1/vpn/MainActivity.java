package com.tester1.vpn;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.BroadcastReceiver;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.PackageManager;
import android.content.res.ColorStateList;
import android.net.Uri;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.InputType;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.RadioButton;
import android.widget.TextView;
import android.widget.Toast;

import com.tester1.vpn.vpn.TesterVpnService;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.List;

public class MainActivity extends Activity {
    private static final int VPN_REQUEST = 1001;
    private static final int NOTIFICATION_REQUEST = 1002;
    private static final int OWNER_TAPS_REQUIRED = 7;
    private static final long OWNER_TAP_WINDOW_MS = 4000L;
    private static final long SPONSOR_PROMPT_DELAY_MS = 2500L;

    // SHA-256("1995")
    private static final String OWNER_PIN_SHA256 =
            "e78f27ab3ef177a9926e6b90e572b9853ce6cf4d87512836e9ae85807ec9d7fe";

    private Button connectButton;
    private TextView statusText;
    private TextView messageText;
    private View statusDot;
    private LinearLayout ownerPanel;
    private LinearLayout sponsorCard;
    private EditText subscriptionInput;
    private EditText manualInput;
    private EditText smartLinkInput;
    private RadioButton subscriptionMode;
    private RadioButton manualMode;
    private Button testSubscriptionButton;
    private Button sponsorButton;
    private boolean receiverRegistered;
    private int ownerTapCount;
    private long ownerTapStartedAt;
    private final Handler sponsorHandler = new Handler(Looper.getMainLooper());
    private boolean sponsorPromptShownForCurrentConnection;

    private final Runnable sponsorPromptRunnable = () -> {
        if (!TesterVpnService.isRunning() || sponsorPromptShownForCurrentConnection) return;
        if (!hasSponsorLink()) return;
        sponsorPromptShownForCurrentConnection = true;
        showSponsorPrompt();
    };

    private final BroadcastReceiver statusReceiver = new BroadcastReceiver() {
        @Override
        public void onReceive(Context context, Intent intent) {
            if (TesterVpnService.ACTION_STATUS.equals(intent.getAction())) {
                renderStatus(intent.getBooleanExtra(TesterVpnService.EXTRA_RUNNING, false),
                        intent.getStringExtra(TesterVpnService.EXTRA_MESSAGE));
            }
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);
        OwnerSettingsStore.ensureDefaults(this);

        TextView ownerTrigger = findViewById(R.id.ownerTrigger);
        ownerPanel = findViewById(R.id.ownerPanel);
        sponsorCard = findViewById(R.id.sponsorCard);
        subscriptionInput = findViewById(R.id.subscriptionInput);
        manualInput = findViewById(R.id.manualInput);
        smartLinkInput = findViewById(R.id.smartLinkInput);
        subscriptionMode = findViewById(R.id.subscriptionMode);
        manualMode = findViewById(R.id.manualMode);
        testSubscriptionButton = findViewById(R.id.testSubscriptionButton);
        sponsorButton = findViewById(R.id.sponsorButton);
        connectButton = findViewById(R.id.connectButton);
        statusText = findViewById(R.id.statusText);
        messageText = findViewById(R.id.messageText);
        statusDot = findViewById(R.id.statusDot);

        ownerTrigger.setOnClickListener(v -> onOwnerTriggerTap());
        findViewById(R.id.pasteSubscriptionButton).setOnClickListener(v -> pasteInto(subscriptionInput));
        findViewById(R.id.pasteManualButton).setOnClickListener(v -> pasteInto(manualInput));
        findViewById(R.id.pasteSmartLinkButton).setOnClickListener(v -> pasteInto(smartLinkInput));
        findViewById(R.id.saveOwnerButton).setOnClickListener(v -> saveOwnerSettings());
        findViewById(R.id.closeOwnerButton).setOnClickListener(v -> closeOwnerMode());
        testSubscriptionButton.setOnClickListener(v -> testSubscription());
        sponsorButton.setOnClickListener(v -> openSponsor());

        connectButton.setOnClickListener(v -> {
            if (TesterVpnService.isRunning()) stopVpn();
            else beginConnect();
        });

        askNotificationPermissionIfNeeded();
        renderStatus(TesterVpnService.isRunning(), null);
    }

    @Override
    protected void onStart() {
        super.onStart();
        IntentFilter filter = new IntentFilter(TesterVpnService.ACTION_STATUS);
        if (Build.VERSION.SDK_INT >= 33) registerReceiver(statusReceiver, filter, RECEIVER_NOT_EXPORTED);
        else registerReceiver(statusReceiver, filter);
        receiverRegistered = true;
    }

    @Override
    protected void onStop() {
        if (receiverRegistered) {
            unregisterReceiver(statusReceiver);
            receiverRegistered = false;
        }
        sponsorHandler.removeCallbacks(sponsorPromptRunnable);
        closeOwnerMode();
        super.onStop();
    }

    @Override
    protected void onResume() {
        super.onResume();
        renderStatus(TesterVpnService.isRunning(), null);
    }

    private void askNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= 33 &&
                checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, NOTIFICATION_REQUEST);
        }
    }

    private void onOwnerTriggerTap() {
        long now = System.currentTimeMillis();
        if (ownerTapCount == 0 || now - ownerTapStartedAt > OWNER_TAP_WINDOW_MS) {
            ownerTapCount = 1;
            ownerTapStartedAt = now;
        } else {
            ownerTapCount++;
        }
        if (ownerTapCount >= OWNER_TAPS_REQUIRED) {
            ownerTapCount = 0;
            ownerTapStartedAt = 0;
            showOwnerPinDialog();
        }
    }

    private void showOwnerPinDialog() {
        EditText pinInput = new EditText(this);
        pinInput.setHint("PIN");
        pinInput.setInputType(InputType.TYPE_CLASS_NUMBER | InputType.TYPE_NUMBER_VARIATION_PASSWORD);
        LinearLayout wrap = new LinearLayout(this);
        int pad = dp(20);
        wrap.setPadding(pad, dp(4), pad, 0);
        wrap.addView(pinInput, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));

        AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle("Owner Mode")
                .setMessage("Enter owner PIN")
                .setView(wrap)
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Unlock", null)
                .create();
        dialog.setOnShowListener(ignored -> dialog.getButton(AlertDialog.BUTTON_POSITIVE)
                .setOnClickListener(v -> {
                    if (constantTimeEquals(sha256(pinInput.getText().toString()), OWNER_PIN_SHA256)) {
                        dialog.dismiss();
                        openOwnerMode();
                    } else {
                        pinInput.setText("");
                        pinInput.setError("Wrong PIN");
                    }
                }));
        dialog.show();
    }

    private void openOwnerMode() {
        try {
            OwnerSettingsStore.ensureDefaults(this);
            String mode = OwnerSettingsStore.mode(this);
            subscriptionInput.setText(OwnerSettingsStore.subscriptionUrl(this));
            manualInput.setText(OwnerSettingsStore.manualConfig(this));
            smartLinkInput.setText(OwnerSettingsStore.adsterraSmartLink(this));
            subscriptionMode.setChecked(OwnerSettingsStore.MODE_SUBSCRIPTION.equals(mode));
            manualMode.setChecked(OwnerSettingsStore.MODE_MANUAL.equals(mode));
            ownerPanel.setVisibility(View.VISIBLE);
            messageText.setText("Owner Mode unlocked");
        } catch (Exception e) {
            ownerPanel.setVisibility(View.VISIBLE);
            messageText.setText("Could not read owner settings.");
        }
    }

    private void closeOwnerMode() {
        if (ownerPanel == null) return;
        if (subscriptionInput != null) subscriptionInput.setText("");
        if (manualInput != null) manualInput.setText("");
        if (smartLinkInput != null) smartLinkInput.setText("");
        ownerPanel.setVisibility(View.GONE);
    }

    private void pasteInto(EditText target) {
        ClipboardManager clipboard = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
        if (clipboard == null || !clipboard.hasPrimaryClip()) {
            Toast.makeText(this, "Clipboard is empty", Toast.LENGTH_SHORT).show();
            return;
        }
        ClipData clip = clipboard.getPrimaryClip();
        if (clip == null || clip.getItemCount() == 0) return;
        CharSequence text = clip.getItemAt(0).coerceToText(this);
        if (text == null) return;
        target.setText(text.toString().trim());
        target.setSelection(target.getText().length());
    }

    private void saveOwnerSettings() {
        String mode = manualMode.isChecked() ? OwnerSettingsStore.MODE_MANUAL : OwnerSettingsStore.MODE_SUBSCRIPTION;
        String subscriptionUrl = subscriptionInput.getText().toString().trim();
        String manual = manualInput.getText().toString().trim();
        String smartLink = smartLinkInput.getText().toString().trim();
        try {
            if (OwnerSettingsStore.MODE_SUBSCRIPTION.equals(mode)) {
                if (TextUtil.isBlank(subscriptionUrl) || !subscriptionUrl.toLowerCase().startsWith("https://")) {
                    throw new IllegalArgumentException("Subscription URL must use HTTPS.");
                }
            } else {
                ProxyUriParser.parse(manual);
            }
            if (!TextUtil.isBlank(manual)) ProxyUriParser.parse(manual);
            if (!TextUtil.isBlank(smartLink) && !smartLink.toLowerCase().startsWith("https://")) {
                throw new IllegalArgumentException("Adsterra SmartLink must use HTTPS.");
            }
            OwnerSettingsStore.save(this, mode, subscriptionUrl, manual, smartLink);
            Toast.makeText(this, "Owner settings saved", Toast.LENGTH_SHORT).show();
            messageText.setText("Owner settings saved.");
            updateSponsorExperience(TesterVpnService.isRunning());
            closeOwnerMode();
        } catch (Exception e) {
            String msg = e.getMessage();
            messageText.setText(TextUtil.isBlank(msg) ? "Invalid owner settings." : msg);
        }
    }

    private boolean hasSponsorLink() {
        try {
            String smartLink = OwnerSettingsStore.adsterraSmartLink(this);
            return !TextUtil.isBlank(smartLink) && smartLink.toLowerCase().startsWith("https://");
        } catch (Exception e) {
            return false;
        }
    }

    private void updateSponsorExperience(boolean running) {
        sponsorHandler.removeCallbacks(sponsorPromptRunnable);
        if (sponsorCard == null) return;

        if (!running || !hasSponsorLink()) {
            sponsorCard.setVisibility(View.GONE);
            if (!running) sponsorPromptShownForCurrentConnection = false;
            return;
        }

        // The sponsor card appears automatically after the VPN is connected.
        // The actual SmartLink opens only after the user chooses VIEW SPONSOR.
        sponsorCard.setVisibility(View.VISIBLE);
        if (!sponsorPromptShownForCurrentConnection) {
            sponsorHandler.postDelayed(sponsorPromptRunnable, SPONSOR_PROMPT_DELAY_MS);
        }
    }

    private void showSponsorPrompt() {
        if (isFinishing() || isDestroyed()) return;
        new AlertDialog.Builder(this)
                .setTitle("Support Kavira VPN")
                .setMessage("Kavira VPN is connected. You can view a sponsor to support the free app.")
                .setNegativeButton("Not now", null)
                .setPositiveButton("VIEW SPONSOR", (dialog, which) -> openSponsor())
                .show();
    }

    private void openSponsor() {
        try {
            String smartLink = OwnerSettingsStore.adsterraSmartLink(this);
            if (TextUtil.isBlank(smartLink) || !smartLink.toLowerCase().startsWith("https://")) {
                Toast.makeText(this, "Sponsor link is not configured", Toast.LENGTH_SHORT).show();
                return;
            }
            Intent browser = new Intent(Intent.ACTION_VIEW, Uri.parse(smartLink));
            startActivity(browser);
        } catch (Exception e) {
            Toast.makeText(this, "Could not open sponsor", Toast.LENGTH_SHORT).show();
        }
    }

    private void testSubscription() {
        final String url = subscriptionInput.getText().toString().trim();
        if (TextUtil.isBlank(url) || !url.toLowerCase().startsWith("https://")) {
            messageText.setText("Subscription URL must use HTTPS.");
            return;
        }
        testSubscriptionButton.setEnabled(false);
        messageText.setText("Checking subscription…");
        new Thread(() -> {
            try {
                List<String> links = SubscriptionClient.fetchSupportedLinks(url);
                runOnUiThread(() -> {
                    testSubscriptionButton.setEnabled(true);
                    messageText.setText("Subscription OK: " + links.size() + " supported node(s).");
                });
            } catch (Exception e) {
                runOnUiThread(() -> {
                    testSubscriptionButton.setEnabled(true);
                    messageText.setText("Subscription check failed.");
                });
            }
        }, "Tester1-Subscription-Test").start();
    }

    private void beginConnect() {
        try {
            OwnerSettingsStore.ensureDefaults(this);
            String mode = OwnerSettingsStore.mode(this);
            if (OwnerSettingsStore.MODE_SUBSCRIPTION.equals(mode)) {
                if (TextUtil.isBlank(OwnerSettingsStore.subscriptionUrl(this))) {
                    messageText.setText("Configuration unavailable.");
                    return;
                }
            } else {
                String manual = OwnerSettingsStore.manualConfig(this);
                if (TextUtil.isBlank(manual)) {
                    messageText.setText("Configuration unavailable.");
                    return;
                }
                ProxyUriParser.parse(manual);
            }
        } catch (Exception e) {
            messageText.setText("Configuration unavailable.");
            return;
        }

        Intent prepare = VpnService.prepare(this);
        if (prepare != null) startActivityForResult(prepare, VPN_REQUEST);
        else startVpn();
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == VPN_REQUEST) {
            if (resultCode == RESULT_OK) startVpn();
            else messageText.setText("VPN permission was not granted.");
        }
    }

    private void startVpn() {
        Intent intent = new Intent(this, TesterVpnService.class);
        intent.setAction(TesterVpnService.ACTION_START);
        applyStatusAppearance(R.string.status_connecting, R.color.connecting_cyan, false, true);
        connectButton.setEnabled(false);
        connectButton.setAlpha(0.75f);
        messageText.setText("");
        if (Build.VERSION.SDK_INT >= 26) startForegroundService(intent);
        else startService(intent);
    }

    private void stopVpn() {
        Intent intent = new Intent(this, TesterVpnService.class);
        intent.setAction(TesterVpnService.ACTION_STOP);
        startService(intent);
    }

    private void renderStatus(boolean running, String message) {
        connectButton.setEnabled(true);
        connectButton.setAlpha(1f);
        if (running) {
            applyStatusAppearance(R.string.status_connected, R.color.connected_green, true, false);
        } else {
            applyStatusAppearance(R.string.status_disconnected, R.color.disconnected_red, false, false);
        }
        updateSponsorExperience(running);
        if (!TextUtil.isBlank(message)) messageText.setText(message);
    }

    private void applyStatusAppearance(int textRes, int colorRes, boolean running, boolean connecting) {
        int color = getColor(colorRes);
        statusText.setText(textRes);
        statusText.setTextColor(color);
        if (statusDot != null && statusDot.getBackground() != null) {
            statusDot.getBackground().setTintList(ColorStateList.valueOf(color));
        }
        if (connecting) {
            connectButton.setText("CONNECTING...");
            connectButton.setBackgroundResource(R.drawable.button_connect);
        } else if (running) {
            connectButton.setText(R.string.disconnect);
            connectButton.setBackgroundResource(R.drawable.button_disconnect);
        } else {
            connectButton.setText(R.string.connect);
            connectButton.setBackgroundResource(R.drawable.button_connect);
        }
    }

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }

    private static String sha256(String value) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] result = digest.digest(value.getBytes(StandardCharsets.UTF_8));
            StringBuilder out = new StringBuilder(result.length * 2);
            for (byte b : result) out.append(String.format("%02x", b & 0xff));
            return out.toString();
        } catch (Exception e) {
            return "";
        }
    }

    private static boolean constantTimeEquals(String a, String b) {
        if (a == null || b == null || a.length() != b.length()) return false;
        int diff = 0;
        for (int i = 0; i < a.length(); i++) diff |= a.charAt(i) ^ b.charAt(i);
        return diff == 0;
    }
}
