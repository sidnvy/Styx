//! Exec certainty belongs beside the Host task state it protects.
use super::*;
#[test]
fn authenticated_host_errors_preserve_certainty_and_read_cursor_evidence() {
    use styx_contracts::error::{ErrorCategory, ExecutionCertainty};
    fn projection(result: ExecTaskResult) -> Value {
        assert!(result.is_error);
        result.value
    }
    fn explicit(
        category: ErrorCategory,
        certainty: ExecutionCertainty,
        cursor_may_be_consumed: bool,
    ) -> Result<Reply, ()> {
        Ok(Reply::Error {
            category,
            certainty,
            cursor_may_be_consumed,
        })
    }
    // Typed authenticated Host evidence is the only source of known refusal.
    let denied = HostFailure::from_exchange(&explicit(
        ErrorCategory::PermissionDenied,
        ExecutionCertainty::NotDispatched,
        false,
    ))
    .unwrap();
    let mut mutation_unknown = true;
    let value = projection(denied.mutation_result(&mut mutation_unknown, 17));
    assert_eq!(value["category"], "PERMISSION_DENIED");
    assert_eq!(value["error"], "permission_denied");
    assert_eq!(value["execution_certainty"], "not_dispatched");
    assert_eq!(value["session_id"], 17);
    assert_eq!(value["cursor_may_be_consumed"], false);
    assert_eq!(value["uncertain"], false);
    assert!(!mutation_unknown);
    let unknown = HostFailure::from_exchange(&explicit(
        ErrorCategory::ResultUnknown,
        ExecutionCertainty::Unknown,
        false,
    ))
    .unwrap();
    mutation_unknown = true;
    let value = projection(unknown.mutation_result(&mut mutation_unknown, 17));
    assert_eq!(value["category"], "RESULT_UNKNOWN");
    assert_eq!(value["execution_certainty"], "unknown");
    assert_eq!(value["uncertain"], true);
    assert!(mutation_unknown);
    // Category alone is not certainty: even a permission error can have an
    // unknown effect. Completed without a successful action receipt is no ACK.
    for certainty in [ExecutionCertainty::Unknown, ExecutionCertainty::Completed] {
        mutation_unknown = true;
        let fact = HostFailure::from_exchange(&explicit(
            ErrorCategory::PermissionDenied,
            certainty,
            false,
        ))
        .unwrap();
        let _ = fact.mutation_result(&mut mutation_unknown, 17);
        assert!(mutation_unknown);
    }
    for cursor_consumed in [false, true] {
        let mut cursor_unknown = true; // Production poisons before native await.
        let fact = HostFailure::from_exchange(&explicit(
            ErrorCategory::ResultUnknown,
            ExecutionCertainty::Unknown,
            cursor_consumed,
        ))
        .unwrap();
        let value = projection(fact.read_result(&mut cursor_unknown, 17));
        assert_eq!(value["cursor_may_be_consumed"], cursor_consumed);
        assert_eq!(value["execution_certainty"], "unknown");
        assert_eq!(cursor_unknown, cursor_consumed);
    }
    let mut cursor_unknown = true;
    let _ = denied.read_result(&mut cursor_unknown, 17);
    assert!(!cursor_unknown);
    // No transport or generic adapter error can be upgraded into Host proof,
    // including a local authorization error. Missing replies retain poison.
    assert!(HostFailure::from_exchange(&Err(())).is_none());
}

#[test]
fn known_capacity_is_retryable_and_never_an_unknown_action() {
    fn value(r: ExecTaskResult) -> Value {
        r.value
    }
    let busy = HostFailure {
        category: styx_contracts::error::ErrorCategory::Busy,
        certainty: styx_contracts::error::ExecutionCertainty::NotDispatched,
        cursor_may_be_consumed: false,
    };
    let mut unknown = true;
    let result = value(busy.mutation_result(&mut unknown, 17));
    assert_eq!(result["error"], "capacity_busy");
    assert_eq!(result["uncertain"], false);
    assert_eq!(result["retryable"], true);
    assert!(!unknown);
    for cause in ["capacity", "busy", "capacity_busy"] {
        let r = value(failure(cause, None, false));
        assert_eq!(r["error"], "capacity_busy");
        assert_eq!(r["uncertain"], false);
        assert_eq!(r["retryable"], true);
    }
    assert_eq!(
        value(failure("outcome_unknown", None, true))["uncertain"],
        true,
        "missing replies must retain uncertainty"
    );
}

fn fixture_admission_facts() -> styx_core::policy::AdmissionFacts {
    use styx_contracts::{capability::*, error::Recovery};
    styx_core::policy::AdmissionFacts {
        device_id: "exec-tasks-test-device".try_into().unwrap(),
        grant_revision: 1,
        local_policy_allowed: true,
        descriptor: CapabilityDescriptor {
            contract_version: 1,
            capability_id: CapabilityId::ExecRun,
            scope: Scope::Host,
            provider_id: "codex".try_into().unwrap(),
            configured: true,
            remote_grant: true,
            availability: Availability::Available,
            authorization: Authorization::Granted,
            target_session: None,
            reason: None,
            observed_at: 1,
            observation_generation: 1,
            recovery: Recovery::None,
        },
        session_state: None,
        current_observation: None,
    }
}

#[tokio::test]
async fn read_loops_over_slices_and_completes_command_within_yield_time_ms() {
    use crate::providers::codex::CodexStdio;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use styx_core::operations::OperationLedger;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let (adapter, io) = CodexStdio::fixture_io();
    let (host, authority) = HostCoordinator::new_owned(
        adapter,
        OperationLedger::new("exec-tasks-test-host".try_into().unwrap()),
        fixture_admission_facts(),
    )
    .unwrap();
    let reads = Arc::new(AtomicUsize::new(0));
    let reads_clone = reads.clone();
    let driver = tokio::spawn(async move {
        let (reader, mut writer) = tokio::io::split(io);
        let mut lines = BufReader::new(reader).lines();
        while let Some(line) = lines.next_line().await.unwrap() {
            let q: Value = serde_json::from_str(&line).unwrap();
            let result = match q["method"].as_str().unwrap() {
                "process/start" => json!({"processId": q["params"]["processId"]}),
                "process/read" => {
                    let n = reads_clone.fetch_add(1, Ordering::AcqRel);
                    if n < 2 {
                        json!({"chunks":[],"nextSeq":1,"exited":false,"exitCode":Value::Null,"closed":false,"failure":null})
                    } else if n == 2 {
                        json!({
                            "chunks":[{"seq":1,"stream":"stdout","chunk":"ZGVtby1vawo="}],
                            "nextSeq":2,
                            "exited":true,
                            "exitCode":0,
                            "closed":true,
                            "failure":null
                        })
                    } else {
                        json!({"chunks":[],"nextSeq":2,"exited":true,"exitCode":0,"closed":true,"failure":null})
                    }
                }
                other => panic!("unexpected native method {other}"),
            };
            writer
                .write_all(format!("{}\n", json!({"id":q["id"],"result":result})).as_bytes())
                .await
                .unwrap();
        }
    });

    let env = BTreeMap::new();
    let engine = Engine {
        port: operations::ExecPort {
            coordinator: &host,
            authority: &authority,
            command_environment: &env,
        },
    };
    let spec = serde_json::value::to_raw_value(&json!({
        "argv": ["/bin/sh", "-c", "sleep 0.3 && echo demo-ok"],
        "cwd_file_uri": "file:///owned",
        "environment": {},
        "tty": false
    }))
    .unwrap();
    let result = engine
        .handle(ExecTaskCommand::Run {
            spec,
            max_output_tokens: 1_000,
            yield_time_ms: 2_000,
        })
        .await;
    assert!(!result.is_error, "unexpected error: {}", result.value);
    assert_eq!(result.value["exit_code"], json!(0));
    assert_eq!(result.value["output"], json!("demo-ok\n"));
    assert!(result.value.get("session_id").is_none());
    assert!(reads.load(Ordering::Acquire) >= 3);

    let _ = engine;
    drop(authority);
    host.close_exec_fixture_for_test().await;
    driver.await.unwrap();
}

#[tokio::test]
async fn completed_tasks_are_pruned_beyond_fifty_while_pending_tasks_remain() {
    use crate::providers::codex::CodexStdio;
    use styx_core::operations::OperationLedger;

    let (adapter, _io) = CodexStdio::fixture_io();
    let (host, authority) = HostCoordinator::new_owned(
        adapter,
        OperationLedger::new("exec-prune-test-host".try_into().unwrap()),
        fixture_admission_facts(),
    )
    .unwrap();
    let env = BTreeMap::new();
    let engine = Engine {
        port: operations::ExecPort {
            coordinator: &host,
            authority: &authority,
            command_environment: &env,
        },
    };
    let owner_ref = OwnerRef {
        owner_id: "host-exec-prune".try_into().unwrap(),
        owner_epoch: "epoch-prune".try_into().unwrap(),
    };
    let lease = authority
        .register_verified_owner(owner_ref.owner_id.clone(), owner_ref.owner_epoch.clone())
        .unwrap();
    let binding = Binding {
        lease,
        reference: owner_ref,
        revision: host.grant_revision(),
        generation: host.bootstrap_identity().1.clone(),
    };

    let pending_id = 9_999u64;
    {
        let mut sessions = host.exec_tasks().sessions.lock().unwrap();
        sessions.insert(
            pending_id,
            Arc::new(AsyncMutex::new(Resource {
                binding: binding.clone(),
                target: None,
                start_unknown: false,
                input_unknown: false,
                cursor_unknown: false,
                pending_action: None,
                start_refusal: None,
                completed: None,
                stop_action: None,
                stop_unknown: false,
                stop_requested: false,
            })),
        );
        for id in 1..=55u64 {
            sessions.insert(
                id,
                Arc::new(AsyncMutex::new(Resource {
                    binding: binding.clone(),
                    target: None,
                    start_unknown: false,
                    input_unknown: false,
                    cursor_unknown: false,
                    pending_action: None,
                    start_refusal: None,
                    completed: Some(
                        json!({"exit_code": 0, "output": "", "wall_time_seconds": 0.1}),
                    ),
                    stop_action: None,
                    stop_unknown: false,
                    stop_requested: false,
                })),
            );
        }
    }
    for id in 1..=55u64 {
        engine.record_completed(id);
    }

    let listed = engine.handle(ExecTaskCommand::List).await;
    assert!(!listed.is_error);
    let tasks = listed.value["tasks"].as_array().unwrap();
    assert_eq!(tasks.len(), 51);
    assert!(
        tasks
            .iter()
            .any(|t| t["session_id"] == json!(pending_id) && t["status"] == json!("pending"))
    );
    for evicted_id in 1..=5u64 {
        assert!(!tasks.iter().any(|t| t["session_id"] == json!(evicted_id)));
    }
    for kept_id in 6..=55u64 {
        assert!(tasks.iter().any(|t| t["session_id"] == json!(kept_id)));
    }
    let _ = engine;
    drop(authority);
    host.close_exec_fixture_for_test().await;
}

#[tokio::test]
async fn token_budget_handles_20kb_cleanly_and_exited_large_output_returns_head_tail_without_pending()
 {
    use crate::providers::codex::CodexStdio;
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use styx_core::operations::OperationLedger;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let (adapter, io) = CodexStdio::fixture_io();
    let (host, authority) = HostCoordinator::new_owned(
        adapter,
        OperationLedger::new("exec-drain-test-host".try_into().unwrap()),
        fixture_admission_facts(),
    )
    .unwrap();
    let scenario = Arc::new(AtomicUsize::new(0));
    let scenario_ref = scenario.clone();
    let offset_pos = Arc::new(AtomicUsize::new(0));
    let offset_ref = offset_pos.clone();
    let seq_num = Arc::new(AtomicUsize::new(1));
    let seq_ref = seq_num.clone();

    let payload_20kb = format!("HEAD20\n{}TAIL20\n", "a".repeat(20_000));
    let payload_80kb = format!("BEGIN_MARKER\n{}END_MARKER\n", "Z".repeat(80_000));
    let payload_70kb_running = format!("RUN_BEGIN\n{}RUN_END\n", "M".repeat(70_000));

    let driver = tokio::spawn(async move {
        let (reader, mut writer) = tokio::io::split(io);
        let mut lines = BufReader::new(reader).lines();
        while let Some(line) = lines.next_line().await.unwrap() {
            let q: Value = serde_json::from_str(&line).unwrap();
            let result = match q["method"].as_str().unwrap() {
                "process/start" => {
                    offset_ref.store(0, Ordering::Release);
                    seq_ref.store(1, Ordering::Release);
                    scenario_ref.fetch_add(1, Ordering::AcqRel);
                    json!({"processId": q["params"]["processId"]})
                }
                "process/read" => {
                    let cur_scenario = scenario_ref.load(Ordering::Acquire);
                    let max_b = q["params"]["maxBytes"].as_u64().unwrap_or(16_384) as usize;
                    match cur_scenario {
                        1 | 2 => {
                            let bytes = if cur_scenario == 1 {
                                payload_20kb.as_bytes()
                            } else {
                                payload_80kb.as_bytes()
                            };
                            let start = offset_ref.load(Ordering::Acquire);
                            if start >= bytes.len() {
                                let seq = seq_ref.load(Ordering::Acquire);
                                json!({
                                    "chunks": [],
                                    "nextSeq": seq,
                                    "exited": true,
                                    "exitCode": 0,
                                    "closed": true,
                                    "failure": null
                                })
                            } else {
                                let end = (start + max_b).min(bytes.len());
                                offset_ref.store(end, Ordering::Release);
                                let seq = seq_ref.fetch_add(1, Ordering::AcqRel);
                                let encoded = STANDARD.encode(&bytes[start..end]);
                                let drained = end >= bytes.len();
                                json!({
                                    "chunks": [{"seq": seq, "stream": "stdout", "chunk": encoded}],
                                    "nextSeq": seq + 1,
                                    "exited": true,
                                    "exitCode": 0,
                                    "closed": drained,
                                    "failure": null
                                })
                            }
                        }
                        // Scenario 3: Matches real Codex read.rs behavior — exited:false while buffered, exited:true only on final EOF slice
                        3 => {
                            let bytes = payload_70kb_running.as_bytes();
                            let start = offset_ref.load(Ordering::Acquire);
                            if start >= bytes.len() {
                                let seq = seq_ref.load(Ordering::Acquire);
                                json!({
                                    "chunks": [],
                                    "nextSeq": seq,
                                    "exited": true,
                                    "exitCode": 0,
                                    "closed": true,
                                    "failure": null
                                })
                            } else {
                                let end = (start + max_b).min(bytes.len());
                                offset_ref.store(end, Ordering::Release);
                                let seq = seq_ref.fetch_add(1, Ordering::AcqRel);
                                let encoded = STANDARD.encode(&bytes[start..end]);
                                let drained = end >= bytes.len();
                                json!({
                                    "chunks": [{"seq": seq, "stream": "stdout", "chunk": encoded}],
                                    "nextSeq": seq + 1,
                                    "exited": drained,
                                    "exitCode": if drained { json!(0) } else { Value::Null },
                                    "closed": drained,
                                    "failure": null
                                })
                            }
                        }
                        // Scenario 4: Genuinely still-running process exceeding 4 KB respects yield_time_ms deadline and returns session_id pending
                        _ => {
                            let seq = seq_ref.fetch_add(1, Ordering::AcqRel);
                            let chunk_str = "R".repeat(max_b.min(4_000));
                            json!({
                                "chunks": [{"seq": seq, "stream": "stdout", "chunk": STANDARD.encode(chunk_str.as_bytes())}],
                                "nextSeq": seq + 1,
                                "exited": false,
                                "exitCode": Value::Null,
                                "closed": false,
                                "failure": null
                            })
                        }
                    }
                }
                other => panic!("unexpected native method {other}"),
            };
            writer
                .write_all(format!("{}\n", json!({"id": q["id"], "result": result})).as_bytes())
                .await
                .unwrap();
        }
    });

    let env = BTreeMap::new();
    let engine = Engine {
        port: operations::ExecPort {
            coordinator: &host,
            authority: &authority,
            command_environment: &env,
        },
    };
    let make_spec = || {
        serde_json::value::to_raw_value(&json!({
            "argv": ["/bin/sh", "-c", "test"],
            "cwd_file_uri": "file:///owned",
            "environment": {},
            "tty": false
        }))
        .unwrap()
    };

    // 1. Default 10,000 tokens (~40 KB) handles 20 KB output cleanly without pagination
    let r1 = engine
        .handle(ExecTaskCommand::Run {
            spec: make_spec(),
            max_output_tokens: 10_000,
            yield_time_ms: 5_000,
        })
        .await;
    assert!(!r1.is_error, "r1 failed: {}", r1.value);
    assert_eq!(r1.value["exit_code"], json!(0));
    assert!(r1.value.get("session_id").is_none());
    let out1 = r1.value["output"].as_str().unwrap();
    assert!(out1.starts_with("HEAD20\n"));
    assert!(out1.ends_with("TAIL20\n"));

    // 2. Exited 80 KB output with max_output_tokens=1000 (4 KB) drains & returns head+tail + exit_code
    let r2 = engine
        .handle(ExecTaskCommand::Run {
            spec: make_spec(),
            max_output_tokens: 1_000,
            yield_time_ms: 5_000,
        })
        .await;
    assert!(!r2.is_error, "r2 failed: {}", r2.value);
    assert_eq!(r2.value["exit_code"], json!(0));
    assert!(
        r2.value.get("session_id").is_none(),
        "must not trap exited command in pending"
    );
    assert!(r2.value["original_token_count"].as_u64().unwrap() >= 19_000);
    let out2 = r2.value["output"].as_str().unwrap();
    assert!(out2.len() <= 4_000);
    assert!(out2.starts_with("BEGIN_MARKER\n"));
    assert!(out2.contains("truncated"));
    assert!(out2.ends_with("END_MARKER\n"));

    // 3. Running->Exited 70 KB output with default 10,000 tokens (40 KB) still drains before yield_time_ms
    let r3 = engine
        .handle(ExecTaskCommand::Run {
            spec: make_spec(),
            max_output_tokens: 10_000,
            yield_time_ms: 5_000,
        })
        .await;
    assert!(!r3.is_error, "r3 failed: {}", r3.value);
    assert_eq!(r3.value["exit_code"], json!(0));
    assert!(
        r3.value.get("session_id").is_none(),
        "running-before-EOF command finishing within yield_time_ms must not leave pending session"
    );
    let out3 = r3.value["output"].as_str().unwrap();
    assert!(out3.starts_with("RUN_BEGIN\n"));
    assert!(out3.contains("truncated"));
    assert!(out3.ends_with("RUN_END\n"));

    // Verify none of the exited tasks show as "pending" in list_execution_tasks
    let listed = engine.handle(ExecTaskCommand::List).await;
    assert!(
        !listed.value["tasks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["status"] == json!("pending"))
    );

    // 4. Genuinely still-running process hitting max_output_tokens preserves pending session_id at deadline
    let r4 = engine
        .handle(ExecTaskCommand::Run {
            spec: make_spec(),
            max_output_tokens: 1_000,
            yield_time_ms: 150,
        })
        .await;
    assert!(!r4.is_error);
    assert!(r4.value.get("exit_code").is_none());
    assert!(r4.value.get("session_id").is_some());

    let _ = engine;
    drop(authority);
    host.close_exec_fixture_for_test().await;
    driver.await.unwrap();
}

#[tokio::test]
async fn list_reports_completed_for_exited_unread_task_and_preserves_buffered_output() {
    use crate::providers::codex::CodexStdio;
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use styx_core::operations::OperationLedger;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let (adapter, io) = CodexStdio::fixture_io();
    let (host, authority) = HostCoordinator::new_owned(
        adapter,
        OperationLedger::new("exec-list-exited-test-host".try_into().unwrap()),
        fixture_admission_facts(),
    )
    .unwrap();
    let (event_tx, mut event_rx) = tokio::sync::mpsc::channel::<()>(1);
    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();

    let driver = tokio::spawn(async move {
        let (reader, mut writer) = tokio::io::split(io);
        let mut lines = BufReader::new(reader).lines();
        let mut process_id = String::new();
        let mut done_tx = Some(done_tx);
        let mut emitted = false;
        let encoded = STANDARD.encode("EXITED_UNREAD_OK\n");
        loop {
            tokio::select! {
                line = lines.next_line() => {
                    let Some(line) = line.unwrap() else { break; };
                    let q: Value = serde_json::from_str(&line).unwrap();
                    let result = match q["method"].as_str().unwrap() {
                        "process/start" => {
                            process_id = q["params"]["processId"].as_str().unwrap().to_owned();
                            json!({"processId": process_id})
                        }
                        "process/read" => {
                            if emitted {
                                json!({
                                    "chunks": [{"seq": 1, "stream": "stdout", "chunk": encoded}],
                                    "nextSeq": 2,
                                    "exited": true,
                                    "exitCode": 0,
                                    "closed": true,
                                    "failure": null
                                })
                            } else {
                                json!({
                                    "chunks": [],
                                    "nextSeq": 1,
                                    "exited": false,
                                    "exitCode": null,
                                    "closed": false,
                                    "failure": null
                                })
                            }
                        }
                        other => panic!("unexpected rpc method {other}"),
                    };
                    writer
                        .write_all(format!("{}\n", json!({"id": q["id"], "result": result})).as_bytes())
                        .await
                        .unwrap();
                }
                maybe_ev = event_rx.recv(), if !emitted => {
                    emitted = true;
                    if maybe_ev.is_none() {
                        continue;
                    }
                    for note in [
                        json!({"method":"process/output","params":{"processId":process_id,"seq":1,"stream":"stdout","chunk":encoded}}),
                        json!({"method":"process/exited","params":{"processId":process_id,"seq":2,"exitCode":0}}),
                        json!({"method":"process/closed","params":{"processId":process_id,"seq":3}}),
                    ] {
                        writer
                            .write_all(format!("{note}\n").as_bytes())
                            .await
                            .unwrap();
                    }
                    if let Some(tx) = done_tx.take() {
                        let _ = tx.send(());
                    }
                }
            }
        }
    });

    let spec = serde_json::value::to_raw_value(&json!({
        "argv": ["echo", "EXITED_UNREAD_OK"],
        "cwd_file_uri": "file:///tmp",
        "environment": {},
        "tty": false
    }))
    .unwrap();
    let env = BTreeMap::new();
    let engine = Engine {
        port: operations::ExecPort {
            coordinator: &host,
            authority: &authority,
            command_environment: &env,
        },
    };
    let run = engine
        .handle(ExecTaskCommand::Run {
            spec,
            max_output_tokens: 10_000,
            yield_time_ms: 150,
        })
        .await;
    assert!(!run.is_error, "run failed: {}", run.value);
    let session_id = run.value["session_id"]
        .as_u64()
        .expect("pending session_id");

    let initial = engine.handle(ExecTaskCommand::List).await;
    let initial_task = initial.value["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["session_id"] == json!(session_id))
        .unwrap()
        .clone();
    assert_eq!(initial_task["status"], json!("pending"));
    assert_eq!(initial_task["exit_code"], Value::Null);

    // Emit native output/exited/closed notifications without any write_stdin call.
    event_tx.send(()).await.unwrap();
    done_rx.await.unwrap();

    let mut settled = None;
    for _ in 0..200 {
        let listed = engine.handle(ExecTaskCommand::List).await;
        let task = listed.value["tasks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["session_id"] == json!(session_id))
            .unwrap()
            .clone();
        if task["status"] == json!("completed") {
            settled = Some(task);
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
    }
    let settled =
        settled.expect("exited unread task should report completed in list_execution_tasks");
    assert_eq!(settled["exit_code"], json!(0));

    // A later write_stdin still reads the buffered output cleanly.
    let write = engine
        .handle(ExecTaskCommand::Poll {
            session_id,
            chars: String::new(),
            max_output_tokens: 10_000,
            yield_time_ms: 500,
        })
        .await;
    assert!(!write.is_error, "poll failed: {}", write.value);
    assert_eq!(write.value["exit_code"], json!(0));
    assert!(
        write.value["output"]
            .as_str()
            .unwrap()
            .contains("EXITED_UNREAD_OK")
    );

    drop(event_tx);
    let _ = engine;
    drop(authority);
    host.close_exec_fixture_for_test().await;
    driver.await.unwrap();
}
