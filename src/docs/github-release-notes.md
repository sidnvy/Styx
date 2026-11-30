# Styx @VERSION@

Styx connects ChatGPT, Gemini, and other MCP OAuth clients to your Windows,
macOS, Linux, and Android devices through one Gateway. Each computer decides
locally whether to enable commands, Browser Automation and Computer Use. One
conversation can use several computers; several conversations can use the same
computer.

## Changes

Styx `0.8.13` resolves browser file upload bridge deadlocks, restores manual browser upload usability after disconnect/failure, bridges extension download tracking, and bounds large-page snapshots/clicks on top of the `0.8.12` (Android Tier 2 `vdisplay-helper`) and `0.8.11` baselines:

- **Local file upload path & Native Messaging deadlock fix (`browser-worker`, `native_host`, `cdp_relay`)**:
  - Enabled `isLocal: true` on `chromium.connectOverCDP` in `browser-worker` so Playwright uses `DOM.setFileInputFiles` with local paths instead of base64-inlining large files inside >1 MiB `Runtime.callFunctionOn` JSON payloads that tripped Chrome Native Messaging's 1 MiB Host-to-Extension frame limit.
  - Guarded `ExtensionPeer::call` (`cdp_relay`) and `run_native_messaging_bridge` (`native_host`) against `> 1 MiB` outbound frames cleanly with `native_messaging_outbound_too_large`, prevented `stdout_task` breakage on `InvalidInput`, and ensured `run_native_messaging_bridge` exits immediately if stdout breaks rather than blocking forever on `stdin_task.join()`.
- **File chooser cleanup & detach recovery (`browser-extension`, `cdp_relay`)**:
  - Tracked `Page.setInterceptFileChooserDialog` in `TabSession` and restored `{ enabled: false }` during tab detach and session teardown, with matching best-effort cleanup in Chrome Extension `0.2.3` (`background.js`) before `debugger.detach` and on Native Messaging disconnect so manual web uploads remain responsive without reloading the extension or restarting Chrome.
- **Download visibility & Save As detection (`browser-extension`, `cdp_relay`, `browser-worker`)**:
  - Added MV3 `"downloads"` event forwarding in Chrome Extension `0.2.3`, `Browser.setDownloadBehavior` + `Browser.downloadWillBegin` / file-copy / `Browser.downloadProgress` translation in `cdp_relay`, and a 2s settle check in `browser-worker` that surfaces explicit warnings when Chrome pauses on a native Save As dialog (`prompt_for_download`).
- **Large-page snapshots, clicks & diagnostics (`browser-worker`)**:
  - Raised default action timeout to `15000ms`, added a 15s bounded `depth=16` fallback for unbounded `browser_snapshot` and `browser_find`, and added viewport/bridge-vs-Chrome diagnostics on click timeouts and disconnected targets.
- **Previous `0.8.12`, `0.8.11` & `0.8.10` baseline**:
  - Android Tier 2 `vdisplay-helper` multi-display isolation, frozen-tab `connectOverCDP` timeout protection, Chrome Extension `0.2.2` frozen-tab filtering, Native Messaging `read_line` cancel safety, 4-minute idle auto-park, Chrome Tab Group park/wake continuity, and CDP `targetId` normalization.

All existing Gateway MCP tool names, Host identities, device pairings, browser
profiles, and Android/Windows/macOS release signing identities remain unchanged.

### Android signing & in-place upgrades

`Styx-@VERSION@-android-arm64.apk` is signed with the fixed Styx Android release
key (APK Signature Scheme v2/v3, 16 KiB ELF aligned, SHA-256 certificate
fingerprint `a83c569e96981ce31d6ad50dace6094c1f644be7b0a09c3fe84addc74af4b7b3`).
Devices already running a fixed-key release APK can upgrade in place without
re-pairing or re-granting permissions.

## Choose your download

| System | Download | Role |
| --- | --- | --- |
| Windows x64 | `Styx-@VERSION@-windows-x64.exe` | Host, with an optional local Gateway |
| macOS Apple silicon | `Styx-@VERSION@-macos-arm64.dmg` | Host, with an optional local Gateway |
| Linux x86_64 desktop | `styx-@VERSION@-linux-x86_64-desktop.tar.gz` | Host, with an optional local Gateway |
| Linux x86_64 server | `styx-@VERSION@-linux-x86_64-gateway-only.tar.gz` | Gateway only |
| Android arm64 | `Styx-@VERSION@-android-arm64.apk` | Host (phone) |

## Install and connect

**Windows:** run the installer, then open Styx from the Start menu.
**macOS:** open the disk image, copy Styx to Applications, then open it.
Choose to join your existing Gateway or set up a local Gateway and this computer.
Desktop Gateway setup includes the ChatGPT Tunnel configuration.

**Linux:** extract the matching archive, enter its folder, then run `./install.sh`.
The installer retains the program in your user data directory and starts setup.
You can remove the downloaded archive and extracted folder after installation.
Linux uses a terminal setup wizard and systemd user services. For a headless
Gateway to remain running after logout, enable linger for its service account
when setup requests it. Browser and desktop Computer Use require a logged-in
graphical session.

On the Gateway, run `styx invite` (or use its invitation screen). On the joining
computer, enter the Gateway address and one-use pairing code. The computers must
already be able to reach that address; Styx does not configure your VPN or routing.
An invitation admits a computer. It does not grant its capabilities: those are
selected on the Host itself.

Connect ChatGPT once, using the Gateway's Tunnel. On macOS, grant Styx the
Accessibility and Screen Recording permissions needed for Computer Use.

## Existing installations

When upgrading from official 0.5.x releases, update the Gateway and its Hosts
together. The Browser capability protocol changed in 0.6.0; an older Gateway
will not recognize the new Host's Browser capability.

Quit the desktop App, install the complete new package, then reopen Styx from
its installed location. The App uses the Runtime included in that bundle.
On Linux, run the new package's `./install.sh` to update the existing installation.
Keep the existing profiles, identities, pairing, keys and publisher pins, and
retain the prior working package until the new installation is verified.

Closing a desktop window leaves Styx in the tray/menu bar. **Quit Styx** stops
its local tasks and connection. On Linux use `styx quit` and `styx start`;
`styx uninstall` removes its user services while retaining configuration.

## Package verification

Runtime payloads use the existing Styx publisher signature. `SHA256SUMS` covers
all five downloads; `styx-publisher.pub` contains the public publisher key.
Packages contain no paired device profile or private key.

The Windows installer is not Authenticode signed. The macOS App uses the
existing local signing certificate and is not Developer ID notarized. These
packages do not claim operating-system publisher trust.
