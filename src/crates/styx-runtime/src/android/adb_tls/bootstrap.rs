//! Hard-allowlisted Tier 2 (`styx-vdisplay`) bootstrap over loopback ADB-over-TLS.

use super::{AdbTlsError, identity::AdbClientIdentity, protocol::run_loopback_shell_command};

const HELPER_MAIN_CLASS: &str = "com.styx.host.vdisplay.VDisplayHelperMain";
const HELPER_PROCESS_NAME: &str = "styx-vdisplay";

/// Validates that `apk_path` is a safe Android app APK path without shell metacharacters.
pub fn validate_apk_path(apk_path: &str) -> Result<&str, AdbTlsError> {
    let trimmed = apk_path.trim();
    if trimmed.is_empty()
        || trimmed.len() > 512
        || !trimmed.starts_with('/')
        || !trimmed.ends_with(".apk")
        || trimmed.contains("..")
    {
        return Err(AdbTlsError::InvalidArgument("invalid_apk_path"));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'-' | b'_' | b'=' | b'~'))
    {
        return Err(AdbTlsError::InvalidArgument("unsafe_apk_path_chars"));
    }
    Ok(trimmed)
}

/// Constructs the fixed, idempotent detached `app_process` command to launch
/// `styx-vdisplay` under `UID 2000 (shell)` only when no `styx-vdisplay`
/// process is already running (preserving existing managed virtual displays).
pub fn build_vdisplay_bootstrap_command(apk_path: &str) -> Result<String, AdbTlsError> {
    let clean_path = validate_apk_path(apk_path)?;
    Ok(format!(
        "if pgrep -x {HELPER_PROCESS_NAME} >/dev/null 2>&1 || pidof {HELPER_PROCESS_NAME} >/dev/null 2>&1; then          echo styx_vdisplay_already_running;          else          nohup env CLASSPATH={clean_path} app_process /system/bin --nice-name={HELPER_PROCESS_NAME} {HELPER_MAIN_CLASS} </dev/null >/dev/null 2>&1 &          echo styx_vdisplay_started;          fi"
    ))
}

/// Launches `styx-vdisplay` via loopback ADB-over-TLS (`127.0.0.1:<port>`).
pub async fn bootstrap_vdisplay(
    port: u16,
    apk_path: &str,
    identity: &AdbClientIdentity,
) -> Result<String, AdbTlsError> {
    let cmd = build_vdisplay_bootstrap_command(apk_path)?;
    run_loopback_shell_command(port, identity, &cmd).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_valid_android_apk_path_with_idempotency_guard() {
        let p = "/data/app/~~AbCd1234==/com.styx.host-EfGh5678==/base.apk";
        let cmd = build_vdisplay_bootstrap_command(p).unwrap();
        assert!(cmd.contains(p));
        assert!(cmd.contains("com.styx.host.vdisplay.VDisplayHelperMain"));
        assert!(cmd.contains("--nice-name=styx-vdisplay"));
        assert!(cmd.contains("pgrep -x styx-vdisplay"));
        assert!(cmd.contains("pidof styx-vdisplay"));
        assert!(cmd.contains("styx_vdisplay_already_running"));
        assert!(cmd.contains("styx_vdisplay_started"));
        assert!(!cmd.contains("pm grant"));
    }

    #[test]
    fn rejects_shell_injection_in_apk_path() {
        for bad in [
            "",
            "/data/app/base.apk; id",
            "/data/app/$(id)/base.apk",
            "/data/app/../evil.apk",
            "relative/base.apk",
            "/data/app/not_an_apk.jar",
        ] {
            assert!(
                build_vdisplay_bootstrap_command(bad).is_err(),
                "expected rejection for {bad:?}"
            );
        }
    }
}
