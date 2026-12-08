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
const APP_DESKTOP_NAME: &str = "styx.desktop";
const ICON_NAME: &str = "styx.png";
const ICON_128_PNG: &[u8] = include_bytes!("../../../assets/brand/styx-custom-mcp-icon.png");
const ICON_512_PNG: &[u8] = include_bytes!("../../../assets/brand/styx-logo.png");

fn config_home() -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os("XDG_CONFIG_HOME") {
        let p = PathBuf::from(dir);
        if p.is_absolute() {
            return Some(p);
        }
    }
    std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config"))
}

fn data_home() -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os("XDG_DATA_HOME") {
        let p = PathBuf::from(dir);
        if p.is_absolute() {
            return Some(p);
        }
    }
    std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share"))
}

fn format_exec_cmd(styx_bin: &Path, subcommand: &str) -> String {
    let raw = styx_bin.to_string_lossy();
    if raw.bytes().any(|b| b.is_ascii_whitespace()) {
        format!("\"{}\" {subcommand}", raw.replace('"', "\\\""))
    } else {
        format!("{raw} {subcommand}")
    }
}

pub(crate) fn render_systemd_unit(styx_bin: &Path) -> String {
    let exec = format_exec_cmd(styx_bin, "tray");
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
    let exec = format_exec_cmd(styx_bin, "tray");
    format!(
        "[Desktop Entry]\n\
Type=Application\n\
Name=Styx\n\
Comment=Styx desktop system tray\n\
Exec={exec}\n\
Icon=styx\n\
Terminal=false\n\
Categories=Utility;Network;\n\
X-GNOME-Autostart-enabled=true\n"
    )
}

pub(crate) fn render_app_desktop(styx_bin: &Path) -> String {
    let exec_start = format_exec_cmd(styx_bin, "start");
    let exec_quit = format_exec_cmd(styx_bin, "quit");
    format!(
        "[Desktop Entry]\n\
Type=Application\n\
Version=1.0\n\
Name=Styx\n\
GenericName=Remote Computer Bridge\n\
Comment=Start Styx and show its system tray icon\n\
Exec={exec_start}\n\
Icon=styx\n\
Terminal=false\n\
Categories=Utility;Network;\n\
Keywords=styx;mcp;remote;gateway;host;tray;\n\
StartupNotify=false\n\
Actions=quit;\n\
\n\
[Desktop Action quit]\n\
Name=Quit Styx\n\
Exec={exec_quit}\n"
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

async fn refresh_desktop_caches(data_dir: &Path) {
    let apps_dir = data_dir.join("applications");
    let hicolor_dir = data_dir.join("icons/hicolor");
    for (bin, args) in [
        (
            "/usr/bin/update-desktop-database",
            vec![apps_dir.as_os_str()],
        ),
        (
            "/usr/bin/gtk-update-icon-cache",
            vec![
                std::ffi::OsStr::new("-f"),
                std::ffi::OsStr::new("-t"),
                hicolor_dir.as_os_str(),
            ],
        ),
    ] {
        if !Path::new(bin).exists() {
            continue;
        }
        let mut cmd = Command::new(bin);
        cmd.args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let _ = tokio::time::timeout(Duration::from_secs(3), cmd.status()).await;
    }
}

pub(crate) async fn install_in(
    config_dir: &Path,
    data_dir: &Path,
    bin_dir: &Path,
    run_system_ops: bool,
) {
    let styx_bin = bin_dir.join("styx");
    let unit_path = config_dir.join("systemd/user").join(UNIT_NAME);
    let autostart_path = config_dir.join("autostart").join(DESKTOP_NAME);
    let app_desktop_path = data_dir.join("applications").join(APP_DESKTOP_NAME);
    let icon_128_path = data_dir.join("icons/hicolor/128x128/apps").join(ICON_NAME);
    let icon_512_path = data_dir.join("icons/hicolor/512x512/apps").join(ICON_NAME);

    let _ = write_atomic_mode(&unit_path, render_systemd_unit(&styx_bin).as_bytes(), 0o644);
    let _ = write_atomic_mode(
        &autostart_path,
        render_autostart_desktop(&styx_bin).as_bytes(),
        0o644,
    );
    let _ = write_atomic_mode(
        &app_desktop_path,
        render_app_desktop(&styx_bin).as_bytes(),
        0o644,
    );
    let _ = write_atomic_mode(&icon_128_path, ICON_128_PNG, 0o644);
    let _ = write_atomic_mode(&icon_512_path, ICON_512_PNG, 0o644);

    if !run_system_ops {
        return;
    }
    let _ = run_systemctl(&["daemon-reload"]).await;
    let _ = run_systemctl(&["enable", UNIT_NAME]).await;
    if has_active_graphical_session().await {
        let _ = run_systemctl(&["restart", "--no-block", UNIT_NAME]).await;
    }
    refresh_desktop_caches(data_dir).await;
}

pub(crate) async fn refresh_after_upgrade_in(
    config_dir: &Path,
    data_dir: &Path,
    bin_dir: &Path,
    run_system_ops: bool,
) {
    install_in(config_dir, data_dir, bin_dir, run_system_ops).await;
}

pub(crate) async fn uninstall_in(config_dir: &Path, data_dir: &Path, run_system_ops: bool) {
    if run_system_ops {
        let _ = run_systemctl(&["stop", UNIT_NAME]).await;
        let _ = run_systemctl(&["disable", UNIT_NAME]).await;
    }
    for path in [
        config_dir.join("systemd/user").join(UNIT_NAME),
        config_dir.join("autostart").join(DESKTOP_NAME),
        data_dir.join("applications").join(APP_DESKTOP_NAME),
        data_dir.join("icons/hicolor/128x128/apps").join(ICON_NAME),
        data_dir.join("icons/hicolor/512x512/apps").join(ICON_NAME),
    ] {
        let _ = fs::remove_file(&path);
    }
    if run_system_ops {
        let _ = run_systemctl(&["daemon-reload"]).await;
        refresh_desktop_caches(data_dir).await;
    }
}

pub(super) async fn install_best_effort(bin_dir: &Path) {
    if let (Some(cfg), Some(data)) = (config_home(), data_home()) {
        install_in(&cfg, &data, bin_dir, true).await;
    }
}

pub(super) async fn refresh_after_upgrade_best_effort(bin_dir: &Path) {
    if let (Some(cfg), Some(data)) = (config_home(), data_home()) {
        refresh_after_upgrade_in(&cfg, &data, bin_dir, true).await;
    }
}

pub(super) async fn uninstall_best_effort() {
    if let (Some(cfg), Some(data)) = (config_home(), data_home()) {
        uninstall_in(&cfg, &data, true).await;
    }
}

pub(super) async fn start_best_effort() {
    if !has_active_graphical_session().await {
        return;
    }
    if config_home().is_some_and(|cfg| cfg.join("systemd/user").join(UNIT_NAME).exists())
        && run_systemctl(&["start", "--no-block", UNIT_NAME]).await
    {
        return;
    }
    if let Ok(exe) = std::env::current_exe() {
        let _ = std::process::Command::new(exe)
            .arg("tray")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
    }
}

pub(super) async fn stop_best_effort() {
    if config_home().is_some_and(|cfg| cfg.join("systemd/user").join(UNIT_NAME).exists()) {
        let _ = run_systemctl(&["stop", "--no-block", UNIT_NAME]).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn tray_install_and_uninstall_are_idempotent_and_clean() {
        let base = std::env::temp_dir().join(format!("styx-tray-install-{}", std::process::id()));
        let cfg = base.join("config");
        let data = base.join("data");
        let bin = base.join("bin");
        install_in(&cfg, &data, &bin, false).await;
        // Second call cleanly overwrites in place (idempotent upgrade path)
        install_in(&cfg, &data, &bin, false).await;

        let unit = fs::read_to_string(cfg.join("systemd/user").join(UNIT_NAME)).unwrap();
        assert!(unit.contains(&format!("ExecStart={} tray", bin.join("styx").display())));
        assert!(unit.contains("PartOf=graphical-session.target"));
        assert!(unit.contains("Restart=on-failure"));

        let autostart = fs::read_to_string(cfg.join("autostart").join(DESKTOP_NAME)).unwrap();
        assert!(autostart.contains(&format!("Exec={} tray", bin.join("styx").display())));
        assert!(autostart.contains("Icon=styx"));

        let app_desktop =
            fs::read_to_string(data.join("applications").join(APP_DESKTOP_NAME)).unwrap();
        assert!(app_desktop.contains(&format!("Exec={} start", bin.join("styx").display())));
        assert!(app_desktop.contains("Icon=styx"));
        assert!(app_desktop.contains("[Desktop Action quit]"));
        assert!(app_desktop.contains(&format!("Exec={} quit", bin.join("styx").display())));

        assert_eq!(
            fs::read(data.join("icons/hicolor/128x128/apps").join(ICON_NAME)).unwrap(),
            ICON_128_PNG
        );
        assert_eq!(
            fs::read(data.join("icons/hicolor/512x512/apps").join(ICON_NAME)).unwrap(),
            ICON_512_PNG
        );

        uninstall_in(&cfg, &data, false).await;
        assert!(!cfg.join("systemd/user").join(UNIT_NAME).exists());
        assert!(!cfg.join("autostart").join(DESKTOP_NAME).exists());
        assert!(!data.join("applications").join(APP_DESKTOP_NAME).exists());
        assert!(
            !data
                .join("icons/hicolor/128x128/apps")
                .join(ICON_NAME)
                .exists()
        );
        assert!(
            !data
                .join("icons/hicolor/512x512/apps")
                .join(ICON_NAME)
                .exists()
        );
        // Repeat uninstall on already-clean dir stays safe
        uninstall_in(&cfg, &data, false).await;

        fs::remove_dir_all(base).unwrap();
    }
}
