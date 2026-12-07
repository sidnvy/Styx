//! Thin CLI adapter connecting the Linux SNI tray UI in `styx-runtime` to
//! existing single-authority status observation and service lifecycle commands.
use super::{lifecycle, setup};
use serde_json::{Value, json};
use std::{
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    process::Stdio,
    sync::Arc,
    time::Duration,
};
use styx_contracts::identity::Sha256Digest;
use styx_runtime::{
    management::setup as inputs,
    platform::linux::tray::{TrayBackend, TrayFuture},
};
use tokio::process::Command;
use tokio_util::sync::CancellationToken;

struct CliTrayBackend {
    root: PathBuf,
}

fn deterministic_unit_name(role_dir: &Path, role: &str) -> Option<String> {
    let meta = std::fs::metadata(role_dir).ok()?;
    let digest = Sha256Digest::of_bytes(
        format!(
            "styx-native-service-v1:{}:{}:{}",
            meta.dev(),
            meta.ino(),
            meta.uid()
        )
        .as_bytes(),
    )
    .to_hex();
    Some(format!("styx-native-{}-{role}.service", &digest[..32]))
}

async fn query_unit_state(unit: &str) -> Value {
    let mut cmd = Command::new("/usr/bin/systemctl");
    cmd.args([
        "--user",
        "--no-pager",
        "show",
        "--property=Id,LoadState,ActiveState,MainPID",
        unit,
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::null());
    let Ok(Ok(output)) = tokio::time::timeout(Duration::from_secs(3), cmd.output()).await else {
        return json!({ "state": "unavailable" });
    };
    if !output.status.success() {
        return json!({ "state": "unavailable" });
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let mut active = String::from("unknown");
    let mut main_pid: u64 = 0;
    let mut load = String::from("not-found");
    let mut id = unit.to_owned();
    for line in text.lines() {
        if let Some((k, v)) = line.split_once('=') {
            match k {
                "ActiveState" => active = v.to_owned(),
                "MainPID" => main_pid = v.parse().unwrap_or(0),
                "LoadState" => load = v.to_owned(),
                "Id" if !v.is_empty() => id = v.to_owned(),
                _ => {}
            }
        }
    }
    let installed = load == "loaded";
    json!({
        "state": "observed",
        "os": {
            "installed": installed,
            "active": active,
            "main_pid": main_pid,
            "unit": id,
        }
    })
}

async fn observe_lightweight(root: &Path) -> Result<Value, String> {
    let intent = root.join("inputs/setup-intent.json");
    if !intent.exists() {
        return Ok(json!({ "role": "not_configured" }));
    }
    let answers = setup::Answers::load(&intent).map_err(|e| e.code.to_owned())?;
    let mut services = json!({});
    for name in ["gateway", "host"] {
        let dir = root.join(name);
        if !dir.is_dir() {
            services[name] = json!({ "state": "not_configured" });
        } else if let Some(unit) = deterministic_unit_name(&dir, name) {
            services[name] = query_unit_state(&unit).await;
        } else {
            services[name] = json!({ "state": "unavailable" });
        }
    }
    let gateway = if answers.role.owns_gateway() {
        let gw_dir = root.join("gateway");
        if gw_dir.is_dir() {
            styx_runtime::management::native_gateway_admin::observe(&gw_dir)
                .await
                .unwrap_or_else(|_| json!({ "state": "local_hub" }))
        } else {
            json!({ "state": "not_configured" })
        }
    } else if root.join("inputs/host-deployment.json").exists() {
        let raw = inputs::read_private(&root.join("inputs/host-deployment.json"), 1024 * 1024)
            .map_err(|_| "status_host_deployment_unavailable".to_owned())?;
        let dep: Value = serde_json::from_slice(&raw)
            .map_err(|_| "status_host_deployment_invalid".to_owned())?;
        json!({ "origin": dep["gateway"]["url"], "state": "remote_hub" })
    } else {
        json!({ "state": "not_configured" })
    };
    let mut report = json!({
        "schema": 1,
        "role": answers.role,
        "label": answers.label,
        "services": services,
        "gateway": gateway,
    });
    if let Ok(raw) = inputs::read_private(&root.join("inputs/host-public-identity.json"), 16384)
        && let Ok(identity) = serde_json::from_slice::<Value>(&raw)
        && let Some(device) = identity["device_id"].as_str()
    {
        report["this_computer"] = json!({
            "device_id": device,
            "browser": answers.browser,
            "computer": answers.computer,
        });
    }
    Ok(report)
}

impl TrayBackend for CliTrayBackend {
    fn root_path(&self) -> &Path {
        &self.root
    }

    fn observe_status(&self) -> TrayFuture<Result<Value, String>> {
        let root = self.root.clone();
        Box::pin(async move { observe_lightweight(&root).await })
    }

    fn set_services_running(&self, start: bool) -> TrayFuture<Result<(), String>> {
        let root = self.root.clone();
        Box::pin(async move {
            lifecycle::run(Some(root), start)
                .await
                .map_err(|err| err.code.to_owned())
        })
    }
}

pub(super) async fn run(root: Option<PathBuf>) -> Result<(), setup::Failure> {
    let root = root.map(Ok).unwrap_or_else(setup::root_default)?;
    let stop = CancellationToken::new();
    let signal_stop = stop.clone();
    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
        .map_err(|_| setup::Failure::new("tray_signal_failed"))?;
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|_| setup::Failure::new("tray_signal_failed"))?;
    let sig_task = tokio::spawn(async move {
        tokio::select! {
            _ = sigint.recv() => {},
            _ = sigterm.recv() => {},
            _ = signal_stop.cancelled() => {},
        }
        signal_stop.cancel();
    });
    let result =
        styx_runtime::platform::linux::tray::run(Arc::new(CliTrayBackend { root }), stop.clone())
            .await;
    stop.cancel();
    let _ = sig_task.await;
    result.map_err(|_| setup::Failure::new("tray_runtime_failed"))
}
