# Styx @VERSION@

Styx connects ChatGPT, Gemini, and other MCP OAuth clients to your Windows,
macOS, Linux, and Android devices through one Gateway. Each computer decides
locally whether to enable commands, Browser Automation and Computer Use. One
conversation can use several computers; several conversations can use the same
computer.

## Changes

Styx `0.8.25` turns the Linux desktop client into a complete desktop GUI application with full launcher integration and one-click complete quit, building on `0.8.24`:

- **Complete `Quit Styx` & App Launcher integration (`styx`, `styx-runtime`)**:
  - Added **`Quit Styx`** to the Linux system tray menu (`styx tray`): stops local Host/Gateway user services through the existing `styx quit` owner path and exits the tray cleanly once stop confirmation succeeds (keeping `Hide Tray (Keep Styx Running)` separate from pausing via `Stop Styx (Pause)`).
  - Installed an XDG Application Launcher entry (`~/.local/share/applications/styx.desktop` with `Quit Styx` desktop action) and `hicolor` brand icons (`128x128` and `512x512` `styx.png`), removed cleanly on `styx uninstall`.
  - Synced `styx start` and `styx quit` with `styx-tray.service` in active graphical sessions so launching **Styx** from an app launcher or terminal brings back both services and the tray icon, and quitting stops both.
- **Previous `0.8.24` baseline**:

Styx `0.8.24` fixes Linux UWSM/Hyprland desktop association failures after routine distro `uwsm` upgrades (e.g., Arch `uwsm 0.27.3-1`), building on `0.8.23`:

- **Linux UWSM source trust relaxation (`styx-runtime`)**:
  - Replaced the hardcoded SHA-256 content allowlist for `/usr/share/uwsm/modules/uwsm/main.py`, `/usr/lib/uwsm/signal-handler.sh`, and the `/usr/lib/systemd/user/wayland-*.{service,target}` files with OS-level root-ownership and non-group/world-writable checks (`O_NOFOLLOW`, `is_file`, `uid == 0`, `mode & 0o022 == 0`).
  - Retains live systemd unit topology, cgroup/PID, `SO_PEERCRED`, Hyprland socket ownership, and in-session `SourceFact` digest stability checks while preventing false `desktop_association_unsupported_launch_form` / red tray `Attention` errors across distro `uwsm` updates.
- **Previous `0.8.23` baseline**:

Styx `0.8.23` adds a native Linux desktop system tray (`styx tray`) and hardens outbound Host → Gateway connections against silent half-open drops, building on `0.8.22`:

- **Linux desktop system tray (`styx tray`)**:
  - Added a pure-Rust D-Bus `StatusNotifierItem` + `com.canonical.dbusmenu` tray UI compatible with Hyprland/Quickshell/Waybar, KDE, and GNOME AppIndicator, backed by an ephemeral `$XDG_RUNTIME_DIR/styx/runtime-status-*.json` live status mirror.
  - Visualizes `Connected`, `Connecting / Reconnecting`, `Stopped (Paused)`, and `Attention` (`desktop_session_not_ready`, `gateway_connect_failed`, failed services) with status-badged icons, rich tooltips, Pause/Resume (`Stop Styx` / `Start Styx`), `Copy Status Summary`, `Open Logs`, and `Quit Tray (Keep Styx Running)`.
  - Gracefully exits `0` in headless/SSH sessions without a desktop session bus, and integrates automatically into Linux desktop `install`, `setup`, `upgrade`, and `uninstall` (`styx-tray.service` + `~/.config/autostart/styx-tray.desktop`).
- **Outbound Host → Gateway zombie/half-open recovery (`styx-runtime`)**:
  - Added active WebSocket `Ping`/`Pong` keepalive heartbeats (`15s` interval / `10s` pong timeout), safe OS TCP keepalive + Linux `TCP_KEEPIDLE`/`TCP_KEEPINTVL`/`TCP_KEEPCNT`/`TCP_USER_TIMEOUT` socket options, and immediate `probe_now()` triggers on wall-clock suspend/resume jumps, `if-addrs` network/WARP interface changes, and Linux `logind` `PrepareForSleep` events.
- **Previous `0.8.22` baseline**:

Styx `0.8.22` updates the pinned upstream `cua-driver` worker from `0.47.24` (`b168ff39fe`) to `0.73.3` (`f59b340e09`), building on `0.8.21`:

- **Cua Driver `0.73.3` upstream bump & rebased Styx patch (`src/providers/cua-native`)**:
  - Updated pinned `cua-driver-rs` archive (`f59b340e09a48a9bad90ef96ee5fdbe17c4c8c9a`), `source.json`, runtime/CI/host version pins, and `native-source-pins.json`.
  - Rebases all retained Styx Cua fixes cleanly onto `0.73.3` while absorbing upstream macOS capture/env, Windows DXGI/pointer, and Linux/Hyprland improvements.
- **Previous `0.8.21` baseline**:

Styx `0.8.21` settles already-exited tasks passively in `list_execution_tasks`, building on `0.8.19`, `0.8.18`, and `0.8.17`:

- **Passive exited-task completion reporting (`exec_tasks` / `CodexStdio`)**:
  - Added read-only `observed_exit_code` lookup on retained `process/exited` observations so `list_execution_tasks` reports `"status": "completed"` and the real `"exit_code"` once a background command has exited—even if the caller never calls `write_stdin` again—while preserving buffered output for any subsequent `write_stdin` read and keeping unknown history sticky.
- **Previous `0.8.19` baseline**:

Styx `0.8.19` hardens autonomous Task / Work mode large-output draining and systemd `~` home expansion, building on `0.8.18` and `0.8.17`:

- **End-to-end head+tail drain within `yield_time_ms` (`exec_tasks`)**:
  - Updated `Engine::read()` to transition into bounded head+tail ring-buffer draining even when Codex still reports `ExecutionLiveness::Running` on pre-EOF buffered reads, draining until process exit (`exit_code` + `original_token_count` returned cleanly in 1 call) or until the `yield_time_ms` deadline expires.
- **Standard home-prefix fallback for `workdir: ~` (`Gateway`)**:
  - When systemd Host `environment` omits `HOME` (or `USERPROFILE`), `workdir: ~` / `~/...` infers the user home cleanly from `cwd` when it starts with `/home/<user>`, `/root`, `/Users/<user>`, or `<Drive>:\Users\<user>`, while still rejecting non-home directories.
- **Previous `0.8.18` baseline**:

Styx `0.8.18` adapts Styx MCP (`exec_command`, `write_stdin`) for long autonomous Task / Work loops in Gemini Web and ChatGPT:

- **Autonomous large-output completion without zombie `pending` pagination (`exec_tasks`)**:
  - Mapped `max_output_tokens` properly at `4 bytes/token` up to `64 KiB` (`10000` default = `40 KiB`), eliminating unnecessary multi-turn polling on typical `go test` / `cargo` outputs.
  - When a command has already exited (`ExecutionLiveness::Exited`) with output exceeding the budget (bounded up to `2 MiB` drain), Host drains the remaining stream and returns UTF-8-safe head+tail truncated output (`35%` head / `65%` tail) with `exit_code`, `original_token_count`, and no `pending` `session_id`.
- **LLM-ergonomic Gateway argument & `workdir` parsing (`Gateway` / `PUBLIC-MCP-V1.json`)**:
  - Tolerates explicit JSON `null` on optional `exec_command` / `write_stdin` fields (treated identically to omitted fields), while continuing to reject `null` on required arguments (`cmd`, `session_id`) and unknown keys.
  - Added `~` / `~/...` home expansion in `workdir` using Host `HOME` / `USERPROFILE`, and surfaces `"invalid_workdir"` explicitly on bad directories.
- **Previous `0.8.17` baseline**:

Styx `0.8.17` enables concurrent multi-profile Chrome Extension bridge connections on a single Host (`profileId`, custom `profileLabel`, and `--profile` routing), building on `0.8.16`, `0.8.15`, and `0.8.14`:

- **Chrome Extension `0.2.4` multi-profile identity & popup UI**:
  - Added `"storage"` permission while preserving extension ID `cncjpfhbbnibdjkcheeimdfklfiknibl`.
  - Persists a stable per-profile `styxProfileId` and optional `styxProfileLabel` in `chrome.storage.local`, reporting both in `extension.hello` and `styx.popup.getStatus`.
  - Added read-only `Profile ID` and editable `Profile label` save controls in `popup.html` / `popup.js` (`styx.popup.setProfileLabel`), immediately re-emitting `extension.hello` to update Host registration without disconnecting.
- **Host `BrowserExtensionBridge` multi-peer routing & CLI `--profile` selection**:
  - Replaced single-peer replacement in `BrowserExtensionBridge` with concurrent per-profile registration (`peers` + live `ProfileSnapshot` map), in-place `extension.hello` label/tab refreshes, `Arc::ptr_eq` disconnect guards, and cross-profile `park_tab_group` / `close_tab_group` resolution.
  - Preserved deterministic zero-config routing to `"default"` or the primary connected profile when `--profile` is omitted, while supporting exact `profileId` or unique case-insensitive `profileLabel` selection via `--profile` on `styx host browser-extension cdp-url` and `cdp-proxy`.
  - Added live IPC `"status"` query (`status_live`) so `styx host browser-extension status` reports real-time connected state and active `profiles` details.
- **Previous `0.8.16` baseline**:

Styx `0.8.16` reduces MCP polling overhead, prevents `list_execution_tasks` bloat, and adds fixed-enum Gateway HTTP diagnostic reasons across all MCP clients (ChatGPT, Gemini Web, and generic MCP OAuth clients):

- **Host `exec_tasks` & Gateway `ExecTask` yield improvements**:
  - Fixed `exec_tasks::Engine::read()` clamping every call to a single 100ms slice; `exec_command` and `write_stdin` now loop over bounded read slices until output completes, `max_output_tokens` is reached, or `yield_time_ms` expires.
  - Raised default `yield_time_ms` to `10000` (`250` when `write_stdin` sends `chars`), raised maximum `yield_time_ms` to `60000`, raised `Call::ExecTask` relay response budget to `75s`, and documented these bounds in `PUBLIC-MCP-V1.json` alongside batching/checkpoint guidance.
  - Added bounded retention (`MAX_RETAINED_COMPLETED_TASKS = 50`) in Host `exec_tasks` so `list_execution_tasks` stays compact while preserving all active/pending tasks.
- **Gateway HTTP rejection diagnostics**:
  - Attached fixed, zero-secret static `reason` labels to `gateway_mcp_response` HTTP 4xx/5xx diagnostics in `GatewayHttp` and `PublicMcp`.
- **Previous `0.8.15` baseline**:

- **Public MCP tool annotations (`PUBLIC-MCP-V1.json` / `PublicMcp`)**:
  - Added explicit `annotations` (`destructiveHint: false`, `readOnlyHint: true` for read-only inspection tools `list_execution_tasks` and `desktop_list_tools`) to `exec_command`, `write_stdin`, `list_execution_tasks`, `stop_execution_task`, `desktop_list_tools`, and `desktop_call`.
  - Updated `set_execution_environment_capabilities`, `android_destroy_display`, `android_launch_app`, `android_act`, and `android_run_steps` to `destructiveHint: false`, aligning all 42 public MCP tools under consistent Read/Write classification.
- **Previous `0.8.14` baseline (`cua-driver` / `platform-linux`)**:
  - Wired Hyprland's exact-address Lua IPC activation (`hl.dsp.focus`) and active-window readback (`j/activewindow`) into the shared Wayland and interaction layers (`wayland::hyprland::active_window_target`, `activate_exact_by`, `wayland::activate_hyprland_target`, `open_vptr_session_in`, and `interaction::with_target_foreground`) so foreground operations focus the exact window and restore prior focus cleanly.
  - Gated the optional plugin-only `hyprland_foreground` dispatch path on `hyprland_input::enabled()` (matching background dispatch) and restored standard `press_key.rs` routing, resolving `foreground_unavailable (unsupported_operation)` across `bring_to_front`, `click`, `double_click`, `right_click`, `scroll`, `drag`, `press_key`, `hotkey`, `type_text`, and `set_value`.
  - Preserved exact-target AT-SPI editability + focus validation and Unicode/CJK virtual-keyboard typing for observed element `type_text` / `set_value`, and routed Wayland element click fallbacks through native Wayland foreground delivery instead of falling through to X11.
- **Previous `0.8.13` baseline**:
  - Chrome Extension `0.2.3` + `cdp_relay` / `browser-worker` fixes: local CDP `DOM.setFileInputFiles` uploads (avoiding >1 MiB Native Messaging frames), automatic `Page.setInterceptFileChooserDialog` cleanup on detach/disconnect, MV3 `downloads` event bridging & Save As (`prompt_for_download`) detection, bounded `depth=16` fallback for large-page snapshots/finds, and `15000ms` action timeouts with viewport/bridge diagnostics.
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
