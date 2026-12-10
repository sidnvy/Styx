# Styx Android Tier 2 (`styx-vdisplay`) On-Device Self-Recovery Architecture

## 1. Goal & Scope

Eliminate the need for a desktop computer (`adb`) to restart the Tier 2 UID-2000 virtual display helper (`styx-vdisplay`) after an Android device reboot, while keeping Styx a **single-APK, zero-third-party-dependency** host and minimizing any exposed wireless debugging window.

## 2. Verified Device Baseline (Android 17 / SDK 37)

Observed on both **Pixel 7 Pro** and **Samsung Galaxy Z Fold 8 (`SM-F9710`)**:
- `com.styx.host` already holds `android.permission.WRITE_SECURE_SETTINGS` (granted once via ADB, persists across reboots and APK upgrades).
- System `android` (UID 1000) advertises `_adb-tls-connect._tcp.` via mDNS when Wireless Debugging is active.
- `AdbDebuggingManager` persists trusted Wi-Fi networks (`is_trusted_network=true` keyed by BSSID/SSID); untrusted Wi-Fi networks will refuse automatic `adbd` TLS activation even if `adb_wifi_enabled=1`.
- Android 17 (SDK 37) introduces `ACCESS_LOCAL_NETWORK` (`REVOKE_WHEN_REQUESTED` compatibility state on `targetSdk=36`); manifest declaration and runtime handling must be added before targeting SDK 37.

## 3. Non-Destructive `adb_wifi_enabled` Probe (Phase 0)

Implemented in `VDisplayBinderProvider` (`content://com.styx.host.vdisplay.binder`, method `probe_adb_wifi_settings`):
- Gate: accepts only `SHELL_UID (2000)` / `ROOT_UID (0)` callers.
- Identity isolation: wraps `Settings.Global.getInt` / `putInt` inside `Binder.clearCallingIdentity()` so `SettingsProvider` evaluates `com.styx.host`'s own UID rather than `adb shell`.
- Non-destructive verification: reads `adb_wifi_enabled` (`0` or `1`) and writes back the **exact same value** without toggling Wireless Debugging off.
- Invocation:
  ```bash
  adb shell content call --uri content://com.styx.host.vdisplay.binder --method probe_adb_wifi_settings
  ```

## 4. Rust ADB-over-TLS Module Split (`src/crates/styx-runtime/src/android/adb_tls/`)

All cryptography and wire framing live in safe Rust under `styx-runtime::android::adb_tls` (preserving workspace `unsafe_code = "deny"` and reusing existing workspace crates: `aws-lc-rs`, `rustls`, `tokio-rustls`, `rcgen`, `x509-parser`, `base64`, `zeroize`; zero new third-party dependencies):

| Module | Responsibility | Reused Workspace Crates |
| :--- | :--- | :--- |
| `adb_tls/identity.rs` | Generate & load RSA-2048/PKCS#8 client keypair + self-signed X.509 cert (`CN=styx-host`) and Android ADB public key (`RSAPublicKey` binary struct + base64). | `aws-lc-rs`, `rcgen`, `x509-parser`, `base64`, `zeroize` |
| `adb_tls/spake25519.rs` | BoringSSL-compatible `SPAKE25519` (Ed25519 + SHA-512, 8-multiple cofactor clearing, BoringSSL `kM`/`kN` constants and transcript encoding) in pure safe Rust. | `aws-lc-rs`, `zeroize` |
| `adb_tls/pairing.rs` | ADB Wireless Pairing client (`_adb-tls-pairing._tcp.`): TLS 1.3 handshake with exported keying material (`adb-label\0`), `SPAKE25519` with `password \|\| ekm`, HKDF-SHA256 AES-128-GCM key derivation, and encrypted 8192-byte `PeerInfo` (`ADB_RSA_PUB_KEY`) exchange. | `tokio-rustls`, `aws-lc-rs`, `zeroize` |
| `adb_tls/protocol.rs` | Minimal ADB wire protocol (`A_CNXN`, `A_STLS`, `A_OPEN`, `A_OKAY`, `A_WRTE`, `A_CLSE`) over mTLS (`_adb-tls-connect._tcp.`) strictly targeting `127.0.0.1:<port>`. | `tokio`, `tokio-rustls` |
| `adb_tls/bootstrap.rs` | High-level one-shot `bootstrap_vdisplay(port, apk_path, identity)` that validates `apk_path`, guards against duplicate `styx-vdisplay` launches (`pgrep -x styx-vdisplay \|\| pidof styx-vdisplay`), and otherwise spawns `styx-vdisplay` detached via `app_process` without mutating permissions (`pm grant` is not invoked). | `tokio` |
| `styx-android/src/lib.rs` | Thin JNI entry points exposed to `NativeHost.kt`: `adbGenerateIdentity()`, `adbPair(port, pairingCode, pkcs8Pem)`, and `adbBootstrapVDisplay(port, apkPath, pkcs8Pem)`. | `jni`, `serde_json`, `zeroize` |

## 5. Kotlin Orchestration Layer (`com.styx.host.vdisplay.selfheal`)

| Component | Responsibility |
| :--- | :--- |
| `AdbNsdWatcher.kt` | Uses `NsdManager` to discover `_adb-tls-pairing._tcp.` (during one-time pairing) and `_adb-tls-connect._tcp.` (during recovery). Filters strictly to loopback/self host addresses and connects exclusively to `127.0.0.1:<port>`. |
| `AdbPairingNotification.kt` | Posts a notification with `RemoteInput` so the user can enter the 6-digit Wireless Debugging pairing code directly from the shade without leaving Settings (which would cancel the system pairing dialog). |
| `VDisplaySelfHealCoordinator.kt` | State machine coordinating two recovery paths: (1) **Auto path** (`adb_wifi_enabled` 0→1 → mDNS connect → Rust bootstrap → wait for Binder → immediately reset `adb_wifi_enabled` back to 0); (2) **Semi-auto fallback** (when `putInt` is blocked or Wi-Fi is untrusted/offline: show notification/card and listen passively until the user toggles Wireless Debugging once). |
| `BootRecoveryReceiver.kt` | Listens for `ACTION_BOOT_COMPLETED` (and `ConnectivityManager` Wi-Fi callbacks) to trigger recovery only when the device is already paired with Styx and `VDisplayClient.isConnected()` is `false`. |

## 6. Security & Safety Invariants

1. **Loopback-only execution**: Never connect to LAN IPs discovered via mDNS; always dial `127.0.0.1:<port>` with the locally generated mTLS client certificate.
2. **Zero persistent debug exposure**: If the coordinator turned `adb_wifi_enabled` from `0` to `1`, it MUST restore `0` in a `finally` block as soon as Binder registration succeeds or times out (default 12s budget).
3. **Key protection**: Private key stored inside `CredentialStore` (AES-GCM via Android Keystore, `allowBackup=false`), zeroized in Rust memory after handshake.
4. **Hard command allowlist**: `bootstrap.rs` constructs the `app_process` command from verified `ApplicationInfo.sourceDir` inside Rust—never accepting arbitrary shell strings from Gateway or external intents.
