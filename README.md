# Kavira VPN v1.6.0

Kavira VPN is a minimal Android VPN client with a hidden owner panel and an optional Adsterra SmartLink sponsor flow.

## End-user UI
- Kavira VPN branding and logo
- Connected = green status
- Disconnected = red status
- Connect / Disconnect only for normal users
- When VPN connects, the sponsor card appears automatically
- About 2.5 seconds after a successful connection, a sponsor prompt appears once for that connection
- The Adsterra SmartLink opens only after the user taps **VIEW SPONSOR**

## Hidden owner mode
Tap the **Kavira VPN** title 7 times within 4 seconds and enter PIN `1995`.

Owner can manage:
- Auto subscription URL
- Manual VLESS / VMess / Trojan / Shadowsocks (Outline) key
- Adsterra SmartLink / Direct Link

## Included defaults
- Default subscription URL is preconfigured in the project.
- Default Adsterra SmartLink is preconfigured.
- Existing v1.5 installs with an empty sponsor link migrate to the new default sponsor link automatically.

## Build
Use GitHub Actions: **Build Kavira VPN APK**.
The downloadable artifact is named **Kavira-VPN-v1.6.0**.

## Note
The sponsor prompt is automatic, but the browser is not force-opened. A user action is required before the SmartLink is opened.
