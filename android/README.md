# DESP Android application

This is the native Android shell for the existing DESP client. It opens the DESP HTTPS service inside a dedicated Android app, preserves browser storage for device keys/session data, supports the web client's file picker, and keeps Socket.IO/WebSocket traffic on the same origin.

## Required before building a usable APK

1. Deploy the DESP Node.js server from the project root to a persistent host with HTTPS/WSS.
2. Set `JWT_SECRET` (at least 32 characters), persistent `DATA_DIR` and `PRIVATE_UPLOAD_DIR`, and configure HTTPS/reverse proxy for WebSocket upgrades.
3. Build with the real service URL:

Install Android Studio with JDK 17 and Android SDK 35, and make sure Gradle 8.9 is available. From the `android/` directory generate the Gradle wrapper once (`gradle wrapper --gradle-version 8.9`), then build:

```bash
./gradlew :app:assembleDebug -PDESP_SERVER_URL=https://YOUR-DESP-DOMAIN
```

The default `https://desp.example` is intentionally a placeholder and will not connect. Never ship an APK with that placeholder. The generated debug APK is `app/build/outputs/apk/debug/app-debug.apk`.

## Notes

- This app is a native Android launcher/container for the existing DESP web client, not a second implementation of chat logic.
- The backend remains a separate always-on service. It is not embedded in the APK.
- Uses HTTPS only; cleartext HTTP is disabled.
- The current web client uses WebCrypto and IndexedDB for per-device identity and E2EE keys. Verify these behaviours on target Android versions before public release.
- Push notifications, native call integration, Play Store signing, release build and security review are not included yet.
