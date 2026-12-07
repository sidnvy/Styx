//! Best-effort Linux desktop tray startup integration (systemd graphical-session
//! user unit + XDG autostart fallback). Never enables linger, never uses sudo,
//! and never fails headless install/setup/upgrade/uninstall flows.
use nix::unistd::Uid;
use std::{
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::process::Command;

const UNIT_NAME: &str = "styx-tray.service";
const DESKTOP_NAME: &str = "styx-tray.desktop";

fn config_home() -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os("XDG_CONFIG_HOME") {
        let p = PathBuf::from(dir);
        if p.is_absolute() {
            return Some(p);
        }
    }
    std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config"))
}

fn format_exec_path(styx_bin: &Path) -> String {
    let raw = styx_bin.to_string_lossy();
    if raw.bytes().any(|b| b.is_ascii_whitespace()) {
        format!("\"{}\" tray", raw.replace('"', "\\\""))
    } else {
        format!("{raw} tray")
    }
}

pub(crate) fn render_systemd_unit(styx_bin: &Path) -> String {
    let exec = format_exec_path(styx_bin);
    format!(
        "# Styx native desktop system tray v1\n\
[Unit]\n\
Description=Styx desktop system tray\n\
After=graphical-session.target dbus.service\n\
PartOf=graphical-session.target\n\
\n\
[Service]\n\
Type=simple\n\
ExecStart={exec}\n\
Restart=on-failure\n\
RestartSec=3\n\
UMask=0077\n\
\n\
[Install]\n\
WantedBy=graphical-session.target\n"
    )
}

pub(crate) fn render_autostart_desktop(styx_bin: &Path) -> String {
    let exec = format_exec_path(styx_bin);
    format!(
        "[Desktop Entry]\n\
Type=Application\n\
Name=Styx\n\
Comment=Styx desktop system tray\n\
Exec={exec}\n\
Terminal=false\n\
Categories=Utility;Network;\n\
X-GNOME-Autostart-enabled=true\n"
    )
}

fn write_atomic_mode(path: &Path, content: &[u8], mode: u32) -> std::io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "missing parent"))?;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o755)
        .create(parent)?;
    let tmp = parent.join(format!(
        ".{}.tmp-{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("styx"),
        std::process::id()
    ));
    let _ = fs::remove_file(&tmp);
    let write_res = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&tmp)
        .and_then(|mut f| {
            f.write_all(content)?;
            f.flush()
        });
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

async fn run_systemctl(args: &[&str]) -> bool {
    let runtime = PathBuf::from(format!("/run/user/{}", Uid::current().as_raw()));
    let mut cmd = Command::new("/usr/bin/systemctl");
    cmd.arg("--user")
        .arg("--no-ask-password")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if runtime.is_dir() {
        cmd.env("XDG_RUNTIME_DIR", &runtime);
        let bus = runtime.join("bus");
        if bus.exists() && std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_none() {
            cmd.env(
                "DBUS_SESSION_BUS_ADDRESS",
                format!("unix:path={}", bus.display()),
            );
        }
    }
    matches!(
        tokio::time::timeout(Duration::from_secs(5), cmd.status()).await,
        Ok(Ok(status)) if status.success()
    )
}

async fn has_active_graphical_session() -> bool {
    let env_hint = std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty())
        || std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty());
    if env_hint {
        return true;
    }
    run_systemctl(&["is-active", "--quiet", "graphical-session.target"]).await
}

pub(crate) async fn install_in(config_dir: &Path, bin_dir: &Path, run_systemctl_ops: bool) {
    let styx_bin = bin_dir.join("styx");
    let unit_path = config_dir.join("systemd/user").join(UNIT_NAME);
    let desktop_path = config_dir.join("autostart").join(DESKTOP_NAME);
    let _ = write_atomic_mode(&unit_path, render_systemd_unit(&styx_bin).as_bytes(), 0o644);
    let _ = write_atomic_mode(
        &desktop_path,
        render_autostart_desktop(&styx_bin).as_bytes(),
        0o644,
    );
    if !run_systemctl_ops {
        return;
    }
    let _ = run_systemctl(&["daemon-reload"]).await;
    let _ = run_systemctl(&["enable", UNIT_NAME]).await;
    if has_active_graphical_session().await {
        let _ = run_systemctl(&["restart", "--no-block", UNIT_NAME]).await;
    }
}

pub(crate) async fn refresh_after_upgrade_in(
    config_dir: &Path,
    bin_dir: &Path,
    run_systemctl_ops: bool,
) {
    install_in(config_dir, bin_dir, run_systemctl_ops).await;
}

pub(crate) async fn uninstall_in(config_dir: &Path, run_systemctl_ops: bool) {
    if run_systemctl_ops {
        let _ = run_systemctl(&["stop", UNIT_NAME]).await;
        let _ = run_systemctl(&["disable", UNIT_NAME]).await;
    }
    let unit_path = config_dir.join("systemd/user").join(UNIT_NAME);
    let desktop_path = config_dir.join("autostart").join(DESKTOP_NAME);
    let _ = fs::remove_file(&unit_path);
    let _ = fs::remove_file(&desktop_path);
    if run_systemctl_ops {
        let _ = run_systemctl(&["daemon-reload"]).await;
    }
}

pub(super) async fn install_best_effort(bin_dir: &Path) {
    if let Some(cfg) = config_home() {
        install_in(&cfg, bin_dir, true).await;
    }
}

pub(super) async fn refresh_after_upgrade_best_effort(bin_dir: &Path) {
    if let Some(cfg) = config_home() {
        refresh_after_upgrade_in(&cfg, bin_dir, true).await;
    }
}

pub(super) async fn uninstall_best_effort() {
    if let Some(cfg) = config_home() {
        uninstall_in(&cfg, true).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn tray_install_and_uninstall_are_idempotent_and_clean() {
        let base = std::env::temp_dir().join(format!("styx-tray-install-{}", std::process::id()));
        let cfg = base.join("config");
        let bin = base.join("bin");
        install_in(&cfg, &bin, false).await;
        // Second call cleanly overwrites in place (idempotent upgrade path)
        install_in(&cfg, &bin, false).await;

        let unit = fs::read_to_string(cfg.join("systemd/user").join(UNIT_NAME)).unwrap();
        assert!(unit.contains(&format!("ExecStart={} tray", bin.join("styx").display())));
        assert!(unit.contains("PartOf=graphical-session.target"));
        assert!(unit.contains("Restart=on-failure"));

        let desktop = fs::read_to_string(cfg.join("autostart").join(DESKTOP_NAME)).unwrap();
        assert!(desktop.contains(&format!("Exec={} tray", bin.join("styx").display())));

        uninstall_in(&cfg, false).await;
        assert!(!cfg.join("systemd/user").join(UNIT_NAME).exists());
        assert!(!cfg.join("autostart").join(DESKTOP_NAME).exists());
        // Repeat uninstall on already-clean dir stays safe
        uninstall_in(&cfg, false).await;

        fs::remove_dir_all(base).unwrap();
    }
}
