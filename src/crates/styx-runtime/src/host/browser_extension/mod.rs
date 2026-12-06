//! Host-owned Chrome Extension (MV3) + Native Messaging bridge for zero-prompt
//! attachment to the user's everyday signed-in Chrome/Edge/Chromium profile.
pub mod cdp_proxy;
pub mod cdp_relay;
pub mod native_host;
#[cfg(test)]
mod tests;

pub use cdp_proxy::{LocalCdpProxy, LocalCdpProxyConfig};
pub use cdp_relay::{
    BrowserExtensionBridge, BrowserExtensionProfileStatus, CdpSessionScope, TabGroupCloseOutcome,
    TabGroupParkOutcome,
};

use crate::store::PrivateRoot;
use serde::{Deserialize, Serialize};
use std::{
    fs::OpenOptions,
    io::Write,
    path::{Path, PathBuf},
};
use styx_contracts::error::ErrorCategory;

pub const NATIVE_HOST_NAME: &str = "com.styx.browser_bridge";
pub const EXTENSION_ID: &str = "cncjpfhbbnibdjkcheeimdfklfiknibl";
pub const BROWSER_SESSION_ID: &str = "existing-browser";
pub const BROWSER_OWNER_PREFIX: &str = "host-browser-ext-";
const EXTENSION_DIR: &str = "browser-extension";
const BRIDGE_FILE: &str = "browser-extension-bridge.json";
const MAX_ENDPOINT_LEN: usize = 512;

#[cfg(unix)]
const LAUNCHER_NAME: &str = "browser-extension-host.sh";
#[cfg(windows)]
const LAUNCHER_NAME: &str = "browser-extension-host.cmd";
#[cfg(windows)]
const WINDOWS_MANIFEST_NAME: &str = "com.styx.browser_bridge.json";

struct EmbeddedAsset {
    relative: &'static str,
    bytes: &'static [u8],
}

const EXTENSION_ASSETS: &[EmbeddedAsset] = &[
    EmbeddedAsset {
        relative: "manifest.json",
        bytes: include_bytes!("../../../../../providers/browser-extension/manifest.json"),
    },
    EmbeddedAsset {
        relative: "background.js",
        bytes: include_bytes!("../../../../../providers/browser-extension/background.js"),
    },
    EmbeddedAsset {
        relative: "popup.html",
        bytes: include_bytes!("../../../../../providers/browser-extension/popup.html"),
    },
    EmbeddedAsset {
        relative: "popup.js",
        bytes: include_bytes!("../../../../../providers/browser-extension/popup.js"),
    },
    EmbeddedAsset {
        relative: "icons/icon16.png",
        bytes: include_bytes!("../../../../../providers/browser-extension/icons/icon16.png"),
    },
    EmbeddedAsset {
        relative: "icons/icon48.png",
        bytes: include_bytes!("../../../../../providers/browser-extension/icons/icon48.png"),
    },
    EmbeddedAsset {
        relative: "icons/icon128.png",
        bytes: include_bytes!("../../../../../providers/browser-extension/icons/icon128.png"),
    },
];

/// Read-only status snapshot of the local Chrome Extension bridge.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserExtensionStatus {
    pub installed: bool,
    pub connected: bool,
    #[serde(rename = "extensionId")]
    pub extension_id: String,
    #[serde(rename = "extensionPath", skip_serializing_if = "Option::is_none")]
    pub extension_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub browser: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub profiles: Vec<BrowserExtensionProfileStatus>,
}

pub fn extension_dir(state_dir: &Path) -> PathBuf {
    state_dir.join(EXTENSION_DIR)
}

pub(crate) fn bridge_file_path(state_dir: &Path) -> PathBuf {
    state_dir.join(BRIDGE_FILE)
}

fn launcher_path(state_dir: &Path) -> PathBuf {
    state_dir.join(LAUNCHER_NAME)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BridgeEndpoint {
    schema: u16,
    port: u16,
    token: String,
}

#[cfg(any(windows, test))]
pub(crate) fn strip_windows_verbatim_prefix(raw: &str) -> String {
    if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        rest.to_owned()
    } else {
        raw.to_owned()
    }
}

fn valid_devtools_ws_path(path: &str) -> bool {
    if path == "/devtools/browser" {
        return true;
    }
    let Some(suffix) = path.strip_prefix("/devtools/browser/") else {
        return false;
    };
    !suffix.is_empty()
        && suffix != "."
        && suffix != ".."
        && suffix
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

/// Validates and canonicalizes a loopback-only Chrome DevTools WebSocket URL
/// minted by the Host Extension Bridge.
pub fn validate_loopback_ws_endpoint(raw: &str) -> Result<String, ErrorCategory> {
    use std::net::{Ipv4Addr, Ipv6Addr};
    use url::{Host, Url};

    if raw.chars().any(char::is_control) {
        return Err(ErrorCategory::InvalidRequest);
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_ENDPOINT_LEN {
        return Err(ErrorCategory::InvalidRequest);
    }
    let parsed = Url::parse(trimmed).map_err(|_| ErrorCategory::InvalidRequest)?;
    if parsed.scheme() != "ws"
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(ErrorCategory::InvalidRequest);
    }
    let port = parsed
        .port()
        .filter(|port| *port > 0)
        .ok_or(ErrorCategory::InvalidRequest)?;
    let host = match parsed.host() {
        Some(Host::Ipv4(ip)) if ip == Ipv4Addr::LOCALHOST => "127.0.0.1",
        Some(Host::Ipv6(ip)) if ip == Ipv6Addr::LOCALHOST => "[::1]",
        Some(Host::Domain(domain)) if domain.eq_ignore_ascii_case("localhost") => "localhost",
        _ => return Err(ErrorCategory::InvalidRequest),
    };
    let path = parsed.path();
    if !valid_devtools_ws_path(path) {
        return Err(ErrorCategory::InvalidRequest);
    }
    Ok(format!("ws://{host}:{port}{path}"))
}

fn native_manifest_json(launcher: &Path) -> Result<Vec<u8>, ErrorCategory> {
    let launcher_raw = launcher.to_string_lossy();
    #[cfg(windows)]
    let launcher_path_str = strip_windows_verbatim_prefix(&launcher_raw);
    #[cfg(not(windows))]
    let launcher_path_str = launcher_raw.into_owned();
    let manifest = serde_json::json!({
        "name": NATIVE_HOST_NAME,
        "description": "Styx Browser Bridge",
        "path": launcher_path_str,
        "type": "stdio",
        "allowed_origins": [format!("chrome-extension://{EXTENSION_ID}/")],
    });
    serde_json::to_vec_pretty(&manifest).map_err(|_| ErrorCategory::IntegrityFailure)
}

fn atomic_write(
    dir: &Path,
    path: &Path,
    bytes: &[u8],
    executable: bool,
) -> Result<(), ErrorCategory> {
    let mut temp =
        tempfile::NamedTempFile::new_in(dir).map_err(|_| ErrorCategory::IntegrityFailure)?;
    temp.write_all(bytes)
        .and_then(|()| temp.as_file().sync_all())
        .map_err(|_| ErrorCategory::IntegrityFailure)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if executable { 0o700 } else { 0o600 };
        std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(mode))
            .map_err(|_| ErrorCategory::IntegrityFailure)?;
    }
    #[cfg(not(unix))]
    let _ = executable;
    temp.persist(path)
        .map_err(|_| ErrorCategory::IntegrityFailure)?;
    Ok(())
}

fn ensure_private_dir(path: &Path) -> Result<(), ErrorCategory> {
    if !path.exists() {
        std::fs::create_dir_all(path).map_err(|_| ErrorCategory::IntegrityFailure)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
                .map_err(|_| ErrorCategory::IntegrityFailure)?;
        }
    }
    Ok(())
}

#[cfg(unix)]
fn shell_quote(raw: &str) -> String {
    let escaped = raw.replace('\'', "'\"'\"'");
    format!("'{escaped}'")
}

fn launcher_script_bytes(styx_binary: &Path, state_dir: &Path) -> Result<Vec<u8>, ErrorCategory> {
    let bin_str = styx_binary.to_str().ok_or(ErrorCategory::InvalidRequest)?;
    let state_str = state_dir.to_str().ok_or(ErrorCategory::InvalidRequest)?;
    #[cfg(unix)]
    {
        Ok(format!(
            "#!/bin/sh\nexec {} __browser-extension-bridge --state-dir {}\n",
            shell_quote(bin_str),
            shell_quote(state_str)
        )
        .into_bytes())
    }
    #[cfg(windows)]
    {
        let clean_bin = strip_windows_verbatim_prefix(bin_str);
        let clean_state = strip_windows_verbatim_prefix(state_str);
        Ok(format!(
            "@echo off\r\n\"{clean_bin}\" __browser-extension-bridge --state-dir \"{clean_state}\"\r\n"
        )
        .into_bytes())
    }
}

#[cfg(target_os = "linux")]
fn unix_manifest_dirs() -> Vec<(PathBuf, bool)> {
    let config_home = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(|home| PathBuf::from(home).join(".config"))
        });
    let Some(base) = config_home else {
        return Vec::new();
    };
    vec![
        (base.join("google-chrome/NativeMessagingHosts"), true),
        (base.join("chromium/NativeMessagingHosts"), false),
        (base.join("microsoft-edge/NativeMessagingHosts"), false),
        (
            base.join("BraveSoftware/Brave-Browser/NativeMessagingHosts"),
            false,
        ),
    ]
}

#[cfg(target_os = "macos")]
fn unix_manifest_dirs() -> Vec<(PathBuf, bool)> {
    let Some(home) = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
    else {
        return Vec::new();
    };
    let base = home.join("Library/Application Support");
    vec![
        (base.join("Google/Chrome/NativeMessagingHosts"), true),
        (base.join("Chromium/NativeMessagingHosts"), false),
        (base.join("Microsoft Edge/NativeMessagingHosts"), false),
        (
            base.join("BraveSoftware/Brave-Browser/NativeMessagingHosts"),
            false,
        ),
    ]
}

#[cfg(target_os = "windows")]
const WINDOWS_REG_KEYS: &[&str] = &[
    r"HKCU\Software\Google\Chrome\NativeMessagingHosts\com.styx.browser_bridge",
    r"HKCU\Software\Microsoft\Edge\NativeMessagingHosts\com.styx.browser_bridge",
    r"HKCU\Software\Chromium\NativeMessagingHosts\com.styx.browser_bridge",
];

#[cfg(target_os = "windows")]
fn write_windows_registry_key(key: &str, value: &Path) -> Result<(), ErrorCategory> {
    let status = std::process::Command::new("reg.exe")
        .args([
            "add",
            key,
            "/ve",
            "/t",
            "REG_SZ",
            "/d",
            value.to_str().ok_or(ErrorCategory::InvalidRequest)?,
            "/f",
        ])
        .status()
        .map_err(|_| ErrorCategory::IntegrityFailure)?;
    if status.success() {
        Ok(())
    } else {
        Err(ErrorCategory::IntegrityFailure)
    }
}

#[cfg(target_os = "windows")]
fn delete_windows_registry_key(key: &str) {
    let _ = std::process::Command::new("reg.exe")
        .args(["delete", key, "/f"])
        .status();
}

#[cfg(target_os = "windows")]
fn windows_registry_key_exists(key: &str) -> bool {
    std::process::Command::new("reg.exe")
        .args(["query", key, "/ve"])
        .output()
        .is_ok_and(|out| out.status.success())
}

/// Installs the embedded MV3 extension assets, Native Messaging host launcher, and
/// browser-specific Native Messaging host manifests for this Host `state_dir`.
pub fn install(
    state_dir: &Path,
    styx_binary: &Path,
) -> Result<BrowserExtensionStatus, ErrorCategory> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        let dirs = unix_manifest_dirs();
        install_with_manifest_dirs(state_dir, styx_binary, &dirs)?;
    }
    #[cfg(target_os = "windows")]
    {
        let root = PrivateRoot::open(state_dir).map_err(|_| ErrorCategory::IntegrityFailure)?;
        install_extension_files(state_dir, &root, styx_binary)?;
        let manifest_path = state_dir.join(WINDOWS_MANIFEST_NAME);
        let manifest_bytes = native_manifest_json(&launcher_path(state_dir))?;
        atomic_write(state_dir, &manifest_path, &manifest_bytes, false)?;
        write_windows_registry_key(WINDOWS_REG_KEYS[0], &manifest_path)?;
        for extra in &WINDOWS_REG_KEYS[1..] {
            let _ = write_windows_registry_key(extra, &manifest_path);
        }
    }
    status(state_dir, None)
}

fn install_extension_files(
    state_dir: &Path,
    _root: &PrivateRoot,
    styx_binary: &Path,
) -> Result<PathBuf, ErrorCategory> {
    let canonical_bin =
        std::fs::canonicalize(styx_binary).map_err(|_| ErrorCategory::InvalidRequest)?;
    if !canonical_bin.is_file() {
        return Err(ErrorCategory::InvalidRequest);
    }
    let ext_dir = extension_dir(state_dir);
    ensure_private_dir(&ext_dir)?;
    ensure_private_dir(&ext_dir.join("icons"))?;
    for asset in EXTENSION_ASSETS {
        let dest = ext_dir.join(asset.relative);
        let parent = dest.parent().ok_or(ErrorCategory::IntegrityFailure)?;
        atomic_write(parent, &dest, asset.bytes, false)?;
    }
    let launcher = launcher_path(state_dir);
    let script = launcher_script_bytes(&canonical_bin, state_dir)?;
    atomic_write(state_dir, &launcher, &script, true)?;
    Ok(launcher)
}

pub(crate) fn install_with_manifest_dirs(
    state_dir: &Path,
    styx_binary: &Path,
    manifest_dirs: &[(PathBuf, bool)],
) -> Result<(), ErrorCategory> {
    let root = PrivateRoot::open(state_dir).map_err(|_| ErrorCategory::IntegrityFailure)?;
    let launcher = install_extension_files(state_dir, &root, styx_binary)?;
    let manifest_bytes = native_manifest_json(&launcher)?;
    let mut wrote_any = false;
    for (dir, always_create) in manifest_dirs {
        let browser_root_exists = dir.parent().is_some_and(|p| p.exists());
        if !*always_create && !browser_root_exists {
            continue;
        }
        std::fs::create_dir_all(dir).map_err(|_| ErrorCategory::IntegrityFailure)?;
        let target = dir.join(format!("{NATIVE_HOST_NAME}.json"));
        atomic_write(dir, &target, &manifest_bytes, false)?;
        wrote_any = true;
    }
    if !wrote_any && !manifest_dirs.is_empty() {
        return Err(ErrorCategory::IntegrityFailure);
    }
    Ok(())
}

/// Removes the Native Messaging manifests, Windows registry entries, and launcher script.
pub fn uninstall(state_dir: &Path) -> Result<BrowserExtensionStatus, ErrorCategory> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        uninstall_with_manifest_dirs(state_dir, &unix_manifest_dirs())?;
    }
    #[cfg(target_os = "windows")]
    {
        for key in WINDOWS_REG_KEYS {
            delete_windows_registry_key(key);
        }
        let _ = std::fs::remove_file(state_dir.join(WINDOWS_MANIFEST_NAME));
        let _ = std::fs::remove_file(launcher_path(state_dir));
    }
    status(state_dir, None)
}

pub(crate) fn uninstall_with_manifest_dirs(
    state_dir: &Path,
    manifest_dirs: &[(PathBuf, bool)],
) -> Result<(), ErrorCategory> {
    let _root = PrivateRoot::open(state_dir).map_err(|_| ErrorCategory::IntegrityFailure)?;
    for (dir, _) in manifest_dirs {
        let path = dir.join(format!("{NATIVE_HOST_NAME}.json"));
        if path.exists() {
            let _ = std::fs::remove_file(path);
        }
    }
    let launcher = launcher_path(state_dir);
    if launcher.exists() {
        let _ = std::fs::remove_file(launcher);
    }
    Ok(())
}

fn manifest_installed(manifest_dirs: &[(PathBuf, bool)]) -> bool {
    manifest_dirs
        .iter()
        .any(|(dir, _)| dir.join(format!("{NATIVE_HOST_NAME}.json")).is_file())
}

pub(crate) fn status_with_manifest_dirs(
    state_dir: &Path,
    manifest_dirs: &[(PathBuf, bool)],
    bridge: Option<&BrowserExtensionBridge>,
) -> Result<BrowserExtensionStatus, ErrorCategory> {
    let _root = PrivateRoot::open(state_dir).map_err(|_| ErrorCategory::IntegrityFailure)?;
    let ext_dir = extension_dir(state_dir);
    let assets_ok = ext_dir.join("manifest.json").is_file() && launcher_path(state_dir).is_file();
    let host_ok = manifest_installed(manifest_dirs);
    let installed = assets_ok && host_ok;
    let connected = bridge.is_some_and(BrowserExtensionBridge::is_connected);
    let browser = bridge.and_then(BrowserExtensionBridge::browser_label);
    let profiles = bridge
        .map(BrowserExtensionBridge::profiles)
        .unwrap_or_default();
    Ok(BrowserExtensionStatus {
        installed,
        connected,
        extension_id: EXTENSION_ID.to_owned(),
        extension_path: assets_ok.then(|| ext_dir.to_string_lossy().into_owned()),
        browser,
        profiles,
    })
}

pub fn status(
    state_dir: &Path,
    bridge: Option<&BrowserExtensionBridge>,
) -> Result<BrowserExtensionStatus, ErrorCategory> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        status_with_manifest_dirs(state_dir, &unix_manifest_dirs(), bridge)
    }
    #[cfg(target_os = "windows")]
    {
        let _root = PrivateRoot::open(state_dir).map_err(|_| ErrorCategory::IntegrityFailure)?;
        let ext_dir = extension_dir(state_dir);
        let assets_ok = ext_dir.join("manifest.json").is_file()
            && launcher_path(state_dir).is_file()
            && state_dir.join(WINDOWS_MANIFEST_NAME).is_file();
        let reg_ok = WINDOWS_REG_KEYS
            .iter()
            .any(|k| windows_registry_key_exists(k));
        let installed = assets_ok && reg_ok;
        let connected = bridge.is_some_and(BrowserExtensionBridge::is_connected);
        let browser = bridge.and_then(BrowserExtensionBridge::browser_label);
        let profiles = bridge
            .map(BrowserExtensionBridge::profiles)
            .unwrap_or_default();
        Ok(BrowserExtensionStatus {
            installed,
            connected,
            extension_id: EXTENSION_ID.to_owned(),
            extension_path: assets_ok.then(|| ext_dir.to_string_lossy().into_owned()),
            browser,
            profiles,
        })
    }
}

/// Queries `status` and, when a local Host bridge endpoint is active, enriches
/// `connected`, `browser`, and `profiles` from the live `BrowserExtensionBridge`.
pub async fn status_live(state_dir: &Path) -> Result<BrowserExtensionStatus, ErrorCategory> {
    use std::net::SocketAddr;
    use std::time::Duration;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpStream;

    let mut st = status(state_dir, None)?;
    let Some((port, token)) = read_bridge_endpoint(state_dir) else {
        return Ok(st);
    };
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let Ok(Ok(stream)) =
        tokio::time::timeout(Duration::from_millis(1500), TcpStream::connect(addr)).await
    else {
        return Ok(st);
    };
    let (read_half, mut write_half) = stream.into_split();
    let req = format!(
        "{}\n",
        serde_json::json!({ "type": "status", "token": token })
    );
    if tokio::time::timeout(
        Duration::from_millis(1500),
        write_half.write_all(req.as_bytes()),
    )
    .await
    .is_err()
        || tokio::time::timeout(Duration::from_millis(1500), write_half.flush())
            .await
            .is_err()
    {
        return Ok(st);
    }
    let mut reader = BufReader::new(read_half);
    let mut line = String::new();
    let Ok(Ok(n)) =
        tokio::time::timeout(Duration::from_millis(1500), reader.read_line(&mut line)).await
    else {
        return Ok(st);
    };
    if n == 0 {
        return Ok(st);
    }
    let Ok(reply) = serde_json::from_str::<serde_json::Value>(line.trim()) else {
        return Ok(st);
    };
    if reply.get("type").and_then(serde_json::Value::as_str) != Some("status_ok") {
        return Ok(st);
    }
    if let Some(connected) = reply.get("connected").and_then(serde_json::Value::as_bool) {
        st.connected = connected;
    }
    st.browser = reply
        .get("browser")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    if let Some(raw_profiles) = reply.get("profiles").cloned()
        && let Ok(parsed) =
            serde_json::from_value::<Vec<BrowserExtensionProfileStatus>>(raw_profiles)
    {
        st.profiles = parsed;
    }
    Ok(st)
}

pub(crate) fn read_bridge_endpoint(state_dir: &Path) -> Option<(u16, String)> {
    let path = bridge_file_path(state_dir);
    let meta = std::fs::symlink_metadata(&path).ok()?;
    if !meta.file_type().is_file() || meta.len() > 4096 {
        return None;
    }
    let mut file = OpenOptions::new().read(true).open(&path).ok()?;
    let mut raw = String::new();
    std::io::Read::read_to_string(&mut file, &mut raw).ok()?;
    let parsed: BridgeEndpoint = serde_json::from_str(&raw).ok()?;
    if parsed.schema != 1 || parsed.port == 0 || parsed.token.is_empty() {
        return None;
    }
    Some((parsed.port, parsed.token))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalCdpSession {
    #[serde(rename = "wsEndpoint")]
    pub ws_endpoint: String,
    #[serde(rename = "httpBaseUrl")]
    pub http_base_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub browser: Option<String>,
}

/// Mints an authenticated single-use local loopback CDP endpoint from the running
/// Host `BrowserExtensionBridge` IPC socket (e.g. for `chrome-devtools-mcp` / Antigravity).
pub async fn request_local_cdp_session(
    state_dir: &Path,
    scope: Option<CdpSessionScope>,
    group_title: Option<String>,
    group_color: Option<String>,
) -> Result<LocalCdpSession, ErrorCategory> {
    request_local_cdp_session_for_profile(state_dir, None, scope, group_title, group_color).await
}

pub async fn request_local_cdp_session_for_profile(
    state_dir: &Path,
    profile: Option<&str>,
    scope: Option<CdpSessionScope>,
    group_title: Option<String>,
    group_color: Option<String>,
) -> Result<LocalCdpSession, ErrorCategory> {
    use std::net::SocketAddr;
    use std::time::Duration;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpStream;

    let (port, token) =
        read_bridge_endpoint(state_dir).ok_or(ErrorCategory::CapabilityUnsupported)?;
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let stream = tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(addr))
        .await
        .map_err(|_| ErrorCategory::CapabilityUnsupported)?
        .map_err(|_| ErrorCategory::CapabilityUnsupported)?;
    let (read_half, mut write_half) = stream.into_split();

    let (mode, resolved_title, resolved_color, resolved_session_key) = match scope {
        Some(CdpSessionScope::SharedExisting) => ("shared_existing", None, None, None),
        Some(CdpSessionScope::TabGroup {
            title,
            color,
            session_key,
        }) => ("tab_group", Some(title), Some(color), session_key),
        None => ("tab_group", group_title, group_color, None),
    };
    let mut req = serde_json::json!({
        "type": "open_cdp_session",
        "token": token,
        "mode": mode,
    });
    if let Some(title) = resolved_title {
        req["groupTitle"] = serde_json::Value::String(title);
    }
    if let Some(color) = resolved_color {
        req["groupColor"] = serde_json::Value::String(color);
    }
    if let Some(session_key) = resolved_session_key {
        req["sessionKey"] = serde_json::Value::String(session_key);
    }
    let trimmed_profile = profile.map(str::trim).filter(|s| !s.is_empty());
    if let Some(prof) = trimmed_profile {
        req["profile"] = serde_json::Value::String(prof.to_owned());
    }
    let line = format!("{req}\n");
    write_half
        .write_all(line.as_bytes())
        .await
        .map_err(|_| ErrorCategory::CapabilityUnsupported)?;
    write_half
        .flush()
        .await
        .map_err(|_| ErrorCategory::CapabilityUnsupported)?;

    let mut reader = BufReader::new(read_half);
    let mut reply_line = String::new();
    let n = tokio::time::timeout(Duration::from_secs(3), reader.read_line(&mut reply_line))
        .await
        .map_err(|_| ErrorCategory::CapabilityUnsupported)?
        .map_err(|_| ErrorCategory::CapabilityUnsupported)?;
    if n == 0 {
        return Err(ErrorCategory::CapabilityUnsupported);
    }
    let reply: serde_json::Value =
        serde_json::from_str(reply_line.trim()).map_err(|_| ErrorCategory::ResultUnknown)?;
    if reply.get("type").and_then(serde_json::Value::as_str) != Some("cdp_session_ok") {
        return Err(ErrorCategory::CapabilityUnsupported);
    }
    let ws_raw = reply
        .get("wsEndpoint")
        .and_then(serde_json::Value::as_str)
        .ok_or(ErrorCategory::ResultUnknown)?;
    let ws_endpoint = validate_loopback_ws_endpoint(ws_raw)?;
    let http_base_url = reply
        .get("httpBaseUrl")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .ok_or(ErrorCategory::ResultUnknown)?;
    let browser = reply
        .get("browser")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    Ok(LocalCdpSession {
        ws_endpoint,
        http_base_url,
        browser,
    })
}
