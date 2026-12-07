//! Ephemeral session-local status mirror for Linux desktop observers (e.g. tray).
//! Lives in `$XDG_RUNTIME_DIR/styx` (`tmpfs`, never `PrivateRoot`), holds only fixed
//! non-credential category enums, and binds every snapshot to `(pid, proc_start_time)`
//! so stale or PID-reused files are rejected cleanly.
use crate::foreground::ForegroundEvent;
use nix::unistd::Uid;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

const SCHEMA_V1: u32 = 1;
const MAX_SNAPSHOT_BYTES: u64 = 16 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeStatusSnapshot {
    pub schema: u32,
    pub pid: u32,
    pub start_time: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection_event: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attention_event: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attention_reason: Option<String>,
    pub updated_at_ms: u64,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

pub fn proc_start_time(pid: u32) -> Option<u64> {
    let raw = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let after_comm = raw.rsplit_once(')')?.1;
    // Field 22 in /proc/<pid>/stat is index 19 after ') ' (which starts at field 3).
    after_comm.split_whitespace().nth(19)?.parse::<u64>().ok()
}

pub fn runtime_styx_dir() -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os("XDG_RUNTIME_DIR") {
        let path = PathBuf::from(dir);
        if path.is_absolute() {
            return Some(path.join("styx"));
        }
    }
    let run_user = PathBuf::from(format!("/run/user/{}", Uid::current().as_raw()));
    if run_user.is_dir() {
        return Some(run_user.join("styx"));
    }
    None
}

pub fn snapshot_path_in(runtime_dir: &Path, state_dir: &Path) -> PathBuf {
    let key_path = fs::canonicalize(state_dir).unwrap_or_else(|_| state_dir.to_path_buf());
    let mut hasher = Sha256::new();
    hasher.update(key_path.as_os_str().as_encoded_bytes());
    let digest = hex::encode(hasher.finalize());
    runtime_dir.join(format!("runtime-status-{}.json", &digest[..24]))
}

pub fn snapshot_path(state_dir: &Path) -> Option<PathBuf> {
    let dir = runtime_styx_dir()?;
    Some(snapshot_path_in(&dir, state_dir))
}

pub struct Recorder {
    path: Option<PathBuf>,
    snapshot: RuntimeStatusSnapshot,
    seq: u64,
}

impl Recorder {
    pub fn new(state_dir: &Path) -> Self {
        let pid = std::process::id();
        let start_time = proc_start_time(pid).unwrap_or(0);
        Self {
            path: snapshot_path(state_dir),
            snapshot: RuntimeStatusSnapshot {
                schema: SCHEMA_V1,
                pid,
                start_time,
                connection_event: None,
                connection_reason: None,
                attention_event: None,
                attention_reason: None,
                updated_at_ms: now_ms(),
            },
            seq: 0,
        }
    }

    #[cfg(test)]
    pub(crate) fn for_path(path: PathBuf, pid: u32, start_time: u64) -> Self {
        Self {
            path: Some(path),
            snapshot: RuntimeStatusSnapshot {
                schema: SCHEMA_V1,
                pid,
                start_time,
                connection_event: None,
                connection_reason: None,
                attention_event: None,
                attention_reason: None,
                updated_at_ms: now_ms(),
            },
            seq: 0,
        }
    }

    pub fn record(&mut self, event: &ForegroundEvent) {
        self.record_fields(event.event, event.reason);
    }

    pub fn record_fields(&mut self, event: &str, reason: Option<&str>) {
        match event {
            "connected" => {
                self.snapshot.connection_event = Some("connected".into());
                self.snapshot.connection_reason = None;
            }
            "connecting"
            | "reconnecting"
            | "disconnected"
            | "connection_result_unknown"
            | "configuration_pending"
            | "stopping"
            | "stopped" => {
                self.snapshot.connection_event = Some(event.into());
                self.snapshot.connection_reason = reason.map(Into::into);
            }
            "computer_unavailable" | "browser_unavailable" => {
                self.snapshot.attention_event = Some(event.into());
                self.snapshot.attention_reason = reason.map(Into::into);
            }
            _ => return,
        }
        self.snapshot.updated_at_ms = now_ms();
        self.flush_best_effort();
    }

    fn flush_best_effort(&mut self) {
        let Some(path) = &self.path else {
            return;
        };
        let Some(parent) = path.parent() else {
            return;
        };
        if fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)
            .is_err()
        {
            return;
        }
        let Ok(bytes) = serde_json::to_vec(&self.snapshot) else {
            return;
        };
        self.seq = self.seq.wrapping_add(1);
        let tmp = parent.join(format!(
            ".runtime-status-{}-{}.tmp",
            self.snapshot.pid, self.seq
        ));
        let write_res = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .and_then(|mut file| {
                file.write_all(&bytes)?;
                file.flush()
            });
        if write_res.is_ok() {
            if fs::rename(&tmp, path).is_err() {
                let _ = fs::remove_file(&tmp);
            }
        } else {
            let _ = fs::remove_file(&tmp);
        }
    }
}

pub fn read_for_pid(state_dir: &Path, expected_pid: u32) -> Option<RuntimeStatusSnapshot> {
    let path = snapshot_path(state_dir)?;
    let expected_start = proc_start_time(expected_pid);
    read_for_pid_at(&path, expected_pid, expected_start)
}

pub fn read_for_pid_at(
    path: &Path,
    expected_pid: u32,
    expected_start_time: Option<u64>,
) -> Option<RuntimeStatusSnapshot> {
    if expected_pid == 0 {
        return None;
    }
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() || meta.len() > MAX_SNAPSHOT_BYTES {
        return None;
    }
    let bytes = fs::read(path).ok()?;
    let snap: RuntimeStatusSnapshot = serde_json::from_slice(&bytes).ok()?;
    if snap.schema != SCHEMA_V1 || snap.pid != expected_pid {
        return None;
    }
    if let Some(expected_start) = expected_start_time
        && snap.start_time != expected_start
    {
        return None;
    }
    Some(snap)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recorder_tracks_connection_and_attention_transitions_with_pid_birth_validation() {
        let dir = std::env::temp_dir().join(format!(
            "styx-runtime-status-test-{}-{}",
            std::process::id(),
            now_ms()
        ));
        fs::create_dir_all(&dir).unwrap();
        let state_dir = dir.join("host");
        fs::create_dir_all(&state_dir).unwrap();
        let snap_path = snapshot_path_in(&dir, &state_dir);

        let pid = std::process::id();
        let start = proc_start_time(pid).unwrap_or(12345);
        let mut rec = Recorder::for_path(snap_path.clone(), pid, start);
        rec.record_fields("connecting", None);
        rec.record_fields("disconnected", Some("gateway_connect_failed"));
        let read1 = read_for_pid_at(&snap_path, pid, Some(start)).unwrap();
        assert_eq!(read1.connection_event.as_deref(), Some("disconnected"));
        assert_eq!(
            read1.connection_reason.as_deref(),
            Some("gateway_connect_failed")
        );

        rec.record_fields("connected", None);
        rec.record_fields("computer_unavailable", Some("desktop_session_not_ready"));
        let read2 = read_for_pid_at(&snap_path, pid, Some(start)).unwrap();
        assert_eq!(read2.connection_event.as_deref(), Some("connected"));
        assert_eq!(read2.connection_reason, None);
        assert_eq!(
            read2.attention_event.as_deref(),
            Some("computer_unavailable")
        );
        assert_eq!(
            read2.attention_reason.as_deref(),
            Some("desktop_session_not_ready")
        );

        // Wrong PID or wrong start_time (e.g. reused PID after restart) must be rejected
        assert!(read_for_pid_at(&snap_path, pid + 1, Some(start)).is_none());
        assert!(read_for_pid_at(&snap_path, pid, Some(start + 1)).is_none());

        fs::remove_dir_all(dir).unwrap();
    }
}
